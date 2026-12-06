use std::sync::OnceLock;

use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, contains_ascii_word,
    current_observed_files_lower, has_live_target_endpoint, push_unique, read_bounded_text_files,
};

const HARDWARE_BINS: &[&str] = &[
    "python3", "file", "strings", "binwalk", "iverilog", "vvp", "sox", "ffmpeg", "unzip",
    "objdump", "readelf", "r2", "yosys",
];
const HARDWARE_PY: &[&str] = &["numpy", "scipy", "z3"];

const AI_BINS: &[&str] = &["python3", "file", "strings"];
const AI_PY: &[&str] = &[
    "numpy",
    "scipy",
    "torch",
    "onnxruntime",
    "safetensors",
    "scikit-learn",
    "z3",
    "pillow",
    "opencv",
    "requests",
    "httpx",
];

const OSINT_BINS: &[&str] = &[
    "python3", "exiftool", "file", "strings", "curl", "openssl", "whois", "dig", "pdfinfo",
];
const OSINT_PY: &[&str] = &["pillow", "requests", "dnspython", "exifread"];

const GENERAL_BINS: &[&str] = &[
    "python3", "file", "strings", "nasm", "gcc", "clang", "ld", "objdump", "readelf", "gdb",
    "unzip",
];
const GENERAL_PY: &[&str] = &[
    "z3",
    "sympy",
    "numpy",
    "scipy",
    "numba",
    "pwntools",
    "capstone",
    "pillow",
];

struct ExtendedRegexes {
    hw_sig: Option<Regex>,
    hw_hdl_sig: Option<Regex>,
    hw_lfsr_sig: Option<Regex>,
    hw_fw_sig: Option<Regex>,
    ai_sig: Option<Regex>,
    ai_diff_sig: Option<Regex>,
    ai_guard_sig: Option<Regex>,
    osint_sig: Option<Regex>,
    osint_dms_sig: Option<Regex>,
    osint_prov_sig: Option<Regex>,
    gen_sig: Option<Regex>,
    gen_byte_sig: Option<Regex>,
    gen_auto_sig: Option<Regex>,
    gen_sandbox_sig: Option<Regex>,
}

fn extended_regexes() -> &'static ExtendedRegexes {
    static RE: OnceLock<ExtendedRegexes> = OnceLock::new();
    RE.get_or_init(|| ExtendedRegexes {
        hw_sig: Regex::new(
            r"(?i)\b(baud\s*rate|uart\s+decoded|spi\s+decoded|i2c\s+decoded|demodulat(?:ed|ion)|firmware\s+extracted)\b",
        )
        .ok(),
        hw_hdl_sig: Regex::new(
            r"(?i)\b(hdl\s+inverted|netlist\s+solved|verilog\s+sim(?:ulated|ulation)\s+ok|iverilog\s+ok)\b",
        )
        .ok(),
        hw_lfsr_sig: Regex::new(
            r"(?i)\b(lfsr\s+(?:poly|taps|state)\s+recovered|crc\s+poly\s+matched|shift\s+register\s+inverted)\b",
        )
        .ok(),
        hw_fw_sig: Regex::new(
            r"(?i)\b(firmware\s+table\s+extracted|flash\s+image\s+unpacked|jtag\s+trace\s+decoded)\b",
        )
        .ok(),
        ai_sig: Regex::new(
            r"(?i)\b(weights?\s+(?:loaded|inspected)|decision\s+boundary|accuracy\s*=|loss\s*<|model\s+inverted)\b",
        )
        .ok(),
        ai_diff_sig: Regex::new(
            r"(?i)\b(forward[_\s]?diff\s+(?:ok|verified)|logit\s+delta\s+verified|quantized\s+parity\s+ok)\b",
        )
        .ok(),
        ai_guard_sig: Regex::new(
            r"(?i)\b(guardrail\s+boundary\s+mapped|prompt\s+filter\s+verified|tokenizer\s+edge\s+verified)\b",
        )
        .ok(),
        osint_sig: Regex::new(
            r"(?i)\b(gps\s*(?:lat|lon|coord)|exif\s+found|geotag|archive\s+corroborated)\b",
        )
        .ok(),
        osint_dms_sig: Regex::new(
            r"(?i)\b(dms\s+(?:converted|formatted)|coordinates?\s+rounded|lat/lon\s+verified)\b",
        )
        .ok(),
        osint_prov_sig: Regex::new(
            r"(?i)\b(provenance\s+verified|dns\s+record\s+verified|cert\s+san\s+verified|whois\s+verified)\b",
        )
        .ok(),
        gen_sig: Regex::new(
            r"(?i)\b(round[- ]?trip\s+ok|bfs\s+path\s+found|z3\s+sat|transform\s+inverted)\b",
        )
        .ok(),
        gen_byte_sig: Regex::new(
            r"(?i)\b(byte_constraint\s+(?:ok|verified)|allowlist\s+bytes\s+ok|shellcode\s+len\s+ok)\b",
        )
        .ok(),
        gen_auto_sig: Regex::new(
            r"(?i)\b(finite_state_trace\s+(?:ok|verified)|automaton\s+accept(?:ed|ing)|dp\s+solution\s+verified)\b",
        )
        .ok(),
        gen_sandbox_sig: Regex::new(
            r"(?i)\b(ast\s+filter\s+bypassed|sandbox\s+gadget\s+verified|pyjail\s+local\s+ok)\b",
        )
        .ok(),
    })
}

pub struct HardwareStrategy;

impl CategoryStrategy for HardwareStrategy {
    fn category(&self) -> &'static str {
        "hardware"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 16,
                l1_warn_threshold: 4,
                l1_break_threshold: 6,
                l2_window: 18,
                l2_skeleton_repeat_threshold: 5,
                monologue_threshold: 3,
                l3_failure_repeat_threshold: 2,
                l3_window: 12,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 100,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-sonnet-5-5-high"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("gemini-4-neon-high"),
            ],
            snapshot_max_bytes: 32 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 10, 32 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let observed_files = current_observed_files_lower(input.literal_files);
        let ext_matches = |exts: &[&str]| -> bool {
            observed_files
                .iter()
                .any(|low| exts.iter().any(|ext| low.ends_with(ext)))
        };

        let has_hdl = ext_matches(&[".v", ".sv", ".vhd", ".vhdl", ".vcd"])
            || contains_any_ascii_word(&lower, &["verilog", "yosys", "iverilog"]);
        let has_bus = ext_matches(&[".sal", ".sr", ".csv", ".logicdata"])
            || contains_any_ascii_word(&lower, &["uart", "spi", "i2c", "saleae"]);
        let has_rf = ext_matches(&[".iq", ".raw", ".cf32", ".cs16", ".wav"])
            || contains_any_ascii_word(&lower, &["sdr", "fsk", "ask", "psk", "baud", "ook", "gfsk"]);
        let has_firmware =
            ext_matches(&[".bin", ".fw", ".hex", ".elf", ".img"]) || lower.contains("firmware");
        let has_lfsr_crc = contains_any_ascii_word(&lower, &["lfsr", "crc", "crc32", "crc16", "scrambler"])
            || lower.contains("shift register");
        let has_jtag_swd = contains_any_ascii_word(&lower, &["jtag", "swd"])
            || (contains_ascii_word(&lower, "tms") && contains_ascii_word(&lower, "tck"));
        let has_side_channel = lower.contains("power trace")
            || contains_any_ascii_word(&lower, &["dpa", "cpa", "oscilloscope"])
            || (lower.contains("correlation") && lower.contains("trace"));

        if has_hdl {
            push_unique(&mut sub_archetypes, String::from("hdl_verilog_fpga"));
            push_unique(
                &mut static_facts,
                String::from("HDL/waveform files detected: inspect module ports, clocks, and combinational/sequential logic."),
            );
        }
        if has_bus {
            push_unique(&mut sub_archetypes, String::from("bus_logic_capture"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Logic/bus capture detected: measure exact clock/baud period, idle polarity, bit order (LSB/MSB), and start/stop framing in Python before decoding.",
                ),
            );
        }
        if has_rf {
            push_unique(&mut sub_archetypes, String::from("rf_dsp_signal"));
        }
        if has_firmware {
            push_unique(&mut sub_archetypes, String::from("embedded_firmware"));
        }
        if has_lfsr_crc {
            push_unique(&mut sub_archetypes, String::from("lfsr_crc_hardware"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Hardware LFSR/CRC primitive detected: verify polynomial taps and state trace deterministically via `recurrence_trace` or `checksum_preimage`.",
                ),
            );
        }
        if has_jtag_swd {
            push_unique(&mut sub_archetypes, String::from("jtag_swd_debug"));
        }
        if has_side_channel {
            push_unique(&mut sub_archetypes, String::from("side_channel_power"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("signal_and_protocol"));
        }

        let (available_tools, missing_tools) = toolchain.partition_tools(HARDWARE_BINS, HARDWARE_PY);
        let prefer_escalate = has_hdl || has_bus || has_rf || has_firmware || has_lfsr_crc;
        CategoryPreAnalysis {
            category: String::from("hardware"),
            sub_archetypes,
            static_facts,
            recommended_tracks: vec![
                String::from("Track A (Signal & Bus Framing): determine sample rate, clock/baud period, threshold levels, and decode UART/SPI/I2C or ASK/FSK/PSK frames deterministically."),
                String::from("Track B (Circuit, HDL & Firmware Inversion): analyze Verilog/netlist logic gates, waveform transitions, or firmware tables and invert state constraints with Python/Z3."),
                String::from("Track C (Spectral & Timing Analysis): inspect FFT peaks, symbol timing drift, bit-order (LSB/MSB), and parity/CRC framing."),
            ],
            complexity_checks: vec![String::from(
                "Process large waveform/IQ captures in bounded NumPy slices; never print raw sample arrays to stdout.",
            )],
            recon_checklist: vec![
                String::from("Identify capture/firmware/HDL format, channel count, sample rate, and voltage/bit thresholds."),
                String::from("Determine modulation or serial bus protocol (UART/SPI/I2C/Manchester/FSK/ASK) or HDL target outputs."),
                String::from("Verify deterministic decoding complexity stays well within the compute budget."),
            ],
            available_tools,
            missing_tools,
            planner_guidance: String::from(
                "Hardware planning priority: separate signal/bus framing & demodulation (Slot 1) from HDL/firmware/constraint inversion (Slot 2).",
            ),
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_live_target_endpoint(input),
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = extended_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.hw_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("signal_decoded"), trimmed.chars().take(120).collect()));
            }
            if re.hw_hdl_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("hdl_inverted"), trimmed.chars().take(120).collect()));
            }
            if re.hw_lfsr_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("lfsr_poly_recovered"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.hw_fw_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("firmware_table_extracted"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 6 {
                break;
            }
        }
        out
    }
}

pub struct AiMlStrategy;

impl CategoryStrategy for AiMlStrategy {
    fn category(&self) -> &'static str {
        "ai"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 12,
                l1_warn_threshold: 3,
                l1_break_threshold: 5,
                l2_window: 14,
                l2_skeleton_repeat_threshold: 4,
                monologue_threshold: 2,
                l3_failure_repeat_threshold: 2,
                l3_window: 10,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 95,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-neon-xhigh"),
            ],
            snapshot_max_bytes: 40 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 12, 40 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let observed_files = current_observed_files_lower(input.literal_files);
        let ext_matches = |exts: &[&str]| -> bool {
            observed_files
                .iter()
                .any(|low| exts.iter().any(|ext| low.ends_with(ext)))
        };

        let has_triage_ml = input.triage.is_some_and(|t| !t.ml.is_empty());
        let has_unsafe_pickle = input
            .triage
            .is_some_and(|t| t.ml.iter().any(|m| m.unsafe_pickle));
        let has_weights = has_triage_ml
            || ext_matches(&[
                ".pt",
                ".pth",
                ".onnx",
                ".h5",
                ".npz",
                ".npy",
                ".safetensors",
                ".pkl",
                ".gguf",
                ".ckpt",
                ".joblib",
                ".pb",
                ".tflite",
                ".parquet",
            ]);
        let has_llm_prompt = contains_any_ascii_word(&lower, &["llm", "guardrail", "chatbot", "jailbreak"])
            || lower.contains("system prompt")
            || lower.contains("prompt injection")
            || (contains_ascii_word(&lower, "prompt")
                && (contains_any_ascii_word(
                    &lower,
                    &["assistant", "openai", "anthropic", "chat", "gpt", "claude", "gemini"],
                ) || lower.contains("system_prompt")
                    || lower.contains("user_prompt")));
        let has_remote = has_live_target_endpoint(input);

        let has_nlp = lower.contains("tokenizer")
            || lower.contains("embedding")
            || lower.contains("transformer");
        let has_decision_boundary = lower.contains("classifier")
            || contains_any_ascii_word(&lower, &["loss", "gradient", "logit", "logits", "softmax"]);
        let has_adversarial_evasion = lower.contains("adversarial")
            || lower.contains("perturbation")
            || lower.contains("evasion")
            || lower.contains("misclassif")
            || lower.contains("backdoor trigger")
            || lower.contains("data poisoning")
            || (contains_any_ascii_word(&lower, &["fgsm", "pgd", "linf"])
                && (has_weights || has_decision_boundary || lower.contains("epsilon")));

        if has_weights {
            push_unique(&mut sub_archetypes, String::from("model_weights_inversion"));
            push_unique(
                &mut static_facts,
                String::from("Model/array checkpoint files detected: inspect tensor shapes, metadata keys, and layer equations directly."),
            );
            push_unique(
                &mut static_facts,
                String::from(
                    "Safe model inspection: load PyTorch checkpoints with weights_only=True (or audit pickle opcodes via pickletools first) and prove a local forward-pass differential witness before inversion.",
                ),
            );
        }
        if has_unsafe_pickle {
            push_unique(
                &mut static_facts,
                String::from(
                    "Unsafe pickle ML artifact detected in triage: do NOT execute `pickle.load`/`torch.load` without `weights_only=True`; inspect opcodes statically via `pickletools.dis()`.",
                ),
            );
        }
        if has_adversarial_evasion {
            push_unique(&mut sub_archetypes, String::from("adversarial_evasion"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Adversarial evasion/perturbation surface detected: verify exact norm bound (L_inf/L_2), input preprocessing/clamping pipeline, and run bounded CPU gradient (FGSM/PGD) or analytical boundary projection against a local forward-pass copy.",
                ),
            );
        }
        if has_llm_prompt {
            push_unique(&mut sub_archetypes, String::from("llm_prompt_guardrail"));
            push_unique(
                &mut static_facts,
                String::from(
                    "LLM prompt/guardrail task detected: inspect prompt template, output filters, tool-call schemas, and deterministic boundary conditions before querying live inference endpoints.",
                ),
            );
        }
        if has_nlp {
            push_unique(&mut sub_archetypes, String::from("nlp_or_transformer"));
        }
        if has_decision_boundary {
            push_unique(&mut sub_archetypes, String::from("decision_boundary"));
        }
        if has_remote {
            push_unique(&mut sub_archetypes, String::from("remote_inference_api"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("ml_verification"));
        }

        let (available_tools, missing_tools) = toolchain.partition_tools(AI_BINS, AI_PY);
        let prefer_escalate =
            has_weights || has_decision_boundary || has_nlp || has_adversarial_evasion;
        CategoryPreAnalysis {
            category: String::from("ai"),
            sub_archetypes,
            static_facts,
            recommended_tracks: vec![
                String::from("Track A (Analytical Weight & Architecture Inversion): inspect tensor shapes, linear/affine layers, activation functions, and metadata to invert or extract encoded parameters directly."),
                String::from("Track B (Offline Optimization & Constraint Solving): build a bounded local inference harness using NumPy/PyTorch/Z3 to find inputs satisfying the target score/output condition."),
                String::from("Track C (Preprocessing & Tokenizer Edge Cases): check normalization, quantization, vocabulary mapping, and serialization metadata."),
            ],
            complexity_checks: vec![String::from(
                "Avoid GPU-only code paths or multi-hour training loops; keep inference and optimization bounded to CPU budget.",
            )],
            recon_checklist: vec![
                String::from("Inspect model format, tensor shapes, layer graph, preprocessing pipeline, and exact acceptance threshold."),
                String::from("Confirm whether required ML runtime (numpy/torch/onnxruntime) is installed locally; fall back to pure NumPy/struct parsing if needed."),
                String::from("Estimate optimization or inversion runtime on CPU within budget."),
            ],
            available_tools,
            missing_tools,
            planner_guidance: String::from(
                "AI/ML planning priority: separate direct weight/metadata/algebraic layer inspection (Slot 1) from bounded offline optimization/constraint solving (Slot 2).",
            ),
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_remote,
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = extended_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.ai_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("model_progress"), trimmed.chars().take(120).collect()));
            }
            if re.ai_diff_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("forward_diff_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.ai_guard_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("guardrail_boundary_mapped"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 6 {
                break;
            }
        }
        out
    }
}

pub struct OsintStrategy;

impl CategoryStrategy for OsintStrategy {
    fn category(&self) -> &'static str {
        "osint"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 12,
                l1_warn_threshold: 3,
                l1_break_threshold: 5,
                l2_window: 14,
                l2_skeleton_repeat_threshold: 4,
                monologue_threshold: 3,
                l3_failure_repeat_threshold: 2,
                l3_window: 10,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 90,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-sonnet-5-5-high"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("gemini-4-neon-high"),
            ],
            snapshot_max_bytes: 32 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 10, 24 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let has_image = input.literal_files.iter().any(|f| {
            let low = f.to_ascii_lowercase();
            low.ends_with(".jpg")
                || low.ends_with(".jpeg")
                || low.ends_with(".png")
                || low.ends_with(".webp")
                || low.ends_with(".heic")
        });
        let has_domain_cert =
            contains_any_ascii_word(&lower, &["dns", "whois", "cert", "certificate", "x509", "tls"]);
        if has_image {
            push_unique(&mut sub_archetypes, String::from("image_exif_geoint"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Image GEOINT detected: extract EXIF/GPS DMS tags, XMP/IPTC comments, camera metadata, and timestamps via exiftool/PIL before external lookups; verify DMS-to-decimal rounding.",
                ),
            );
        }
        if has_domain_cert {
            push_unique(&mut sub_archetypes, String::from("domain_cert_metadata"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Domain/certificate artifact detected: inspect DNS/WHOIS/SAN/TLS certificate fields and timestamps deterministically.",
                ),
            );
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("public_metadata_verification"));
        }
        if static_facts.is_empty() {
            push_unique(
                &mut static_facts,
                String::from(
                    "Local-first OSINT: exhaust all embedded file metadata, comments, timestamps, and exact flag-format rules in challenge_dir before external verification.",
                ),
            );
        }

        let (available_tools, missing_tools) = toolchain.partition_tools(OSINT_BINS, OSINT_PY);
        CategoryPreAnalysis {
            category: String::from("osint"),
            sub_archetypes,
            static_facts,
            recommended_tracks: vec![
                String::from("Track A (Local Metadata & EXIF Extraction): inspect image EXIF/XMP/IPTC tags, document properties, embedded strings, and timestamps from local artifacts first."),
                String::from("Track B (Structured Cross-Reference & Format Verification): correlate identifiers, coordinates, or public records strictly per the challenge flag format specification."),
            ],
            complexity_checks: vec![String::from(
                "Exhaust all local metadata/EXIF/header evidence before making any external lookups; format flag string strictly to spec.",
            )],
            recon_checklist: vec![
                String::from("Extract all local EXIF, XMP, PDF/doc metadata, embedded comments, and coordinate clues."),
                String::from("Confirm exact flag format (precision, rounding, case, separators) from the challenge description."),
            ],
            available_tools,
            missing_tools,
            planner_guidance: String::from(
                "OSINT planning priority: extract all local artifact metadata first, then verify exact formatting constraints.",
            ),
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: true,
                prefer_escalate_verify: false,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(300),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = extended_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.osint_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("osint_clue_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .osint_dms_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("dms_coords_formatted"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .osint_prov_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("provenance_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 6 {
                break;
            }
        }
        out
    }
}

pub struct GeneralStrategy;

impl CategoryStrategy for GeneralStrategy {
    fn category(&self) -> &'static str {
        "general"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-sonnet-5-5-high"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("gemini-4-neon-high"),
            ],
            ..CategoryPolicy::default()
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 12, 32 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let has_remote = has_live_target_endpoint(input);
        let has_encoding_chain = lower.contains("base64")
            || lower.contains("base32")
            || lower.contains("rot13")
            || lower.contains("zlib");
        let has_graph_automaton = contains_any_ascii_word(
            &lower,
            &["maze", "graph", "automaton", "dfa", "nfa", "bfs", "dfs"],
        ) || lower.contains("shortest path")
            || lower.contains("shortest_path");
        let has_sandbox_ast = contains_any_ascii_word(&lower, &["pyjail", "ast", "sandbox"])
            || lower.contains("eval(")
            || (lower.contains("exec(") && lower.contains("builtins"));
        let has_asm_sandbox = input
            .literal_files
            .iter()
            .any(|f| f.to_ascii_lowercase().ends_with(".asm"))
            || contains_ascii_word(&lower, "nasm")
            || (lower.contains("syscall") && (lower.contains("rwx") || lower.contains("mmap")));
        let has_constraint_sat =
            contains_any_ascii_word(&lower, &["z3", "cnf", "sudoku", "milp", "sat", "smt"])
                || lower.contains("constraint");
        let has_game_dp = contains_any_ascii_word(
            &lower,
            &["nim", "grundy", "minimax", "dijkstra", "sprague"],
        ) || lower.contains("dynamic programming");
        let has_esoteric = lower.contains("brainfuck")
            || lower.contains("befunge")
            || lower.contains("malbolge")
            || lower.contains("jsfuck")
            || lower.contains("polyglot");

        if has_encoding_chain {
            push_unique(&mut sub_archetypes, String::from("encoding_chain"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Layered encoding chain detected: verify exact transform order via local forward/inverse round-trip (`forward_parity`).",
                ),
            );
        }
        if has_graph_automaton {
            push_unique(&mut sub_archetypes, String::from("graph_automaton"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Graph/automaton puzzle detected: model the full augmented state tuple and verify transition acceptance (`finite_state_trace`).",
                ),
            );
        }
        if has_sandbox_ast {
            push_unique(&mut sub_archetypes, String::from("sandbox_ast"));
            push_unique(
                &mut static_facts,
                String::from(
                    "AST/sandbox allowlist detected: prove payload character/byte compliance (`byte_constraint`) and local sandbox execution (`local_command_witness`) before targeting remote.",
                ),
            );
        }
        if has_asm_sandbox {
            push_unique(&mut sub_archetypes, String::from("assembly_sandbox"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Assembly/machine-code sandbox detected: check exact byte allowlist, max byte length, initial register values, and mmap layout in `.asm` source; compile and test locally via `nasm`/`ld` (`byte_constraint` + `local_command_witness`) before targeting remote.",
                ),
            );
        }
        if has_constraint_sat {
            push_unique(&mut sub_archetypes, String::from("constraint_sat"));
        }
        if has_game_dp {
            push_unique(&mut sub_archetypes, String::from("game_dp_search"));
        }
        if has_esoteric {
            push_unique(&mut sub_archetypes, String::from("esoteric_lang"));
        }
        if has_remote {
            push_unique(&mut sub_archetypes, String::from("remote_interactive"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("algorithmic_puzzle"));
        }

        let (available_tools, missing_tools) = toolchain.partition_tools(GENERAL_BINS, GENERAL_PY);
        CategoryPreAnalysis {
            category: String::from("general"),
            sub_archetypes,
            static_facts,
            recommended_tracks: vec![
                String::from("Track A (First-Principles Artifact, Protocol & Transform Discovery): inspect magic bytes, container headers, schemas, scripts, and exact forward acceptance predicates across any domain without fixed category assumptions."),
                String::from("Track B (Exact Modeling, Inversion & Staged Verification): formulate deterministic inversion, state-space/constraint solving, or protocol replay and prove subtasks via `ctf_stage_verify` (`local_command_witness`)."),
            ],
            complexity_checks: vec![String::from(
                "Verify state space and time complexity remain polynomial and deterministic within budget.",
            )],
            recon_checklist: vec![
                String::from("Inventory all listed files (and archive members), magic headers, formats, codecs, protocols, and exact acceptance predicates."),
                String::from("Classify observed domain surfaces from artifacts (regardless of label) and verify solution complexity stays deterministic within budget."),
            ],
            available_tools,
            missing_tools,
            planner_guidance: String::from(
                "Open-world / general planning priority: derive the true domain from observed artifacts, file formats, and protocols rather than category labels; separate artifact/specification discovery (Slot 1) from exact deterministic inversion or staged `local_command_witness` verification (Slot 2).",
            ),
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_remote,
                prefer_escalate_verify: true,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = extended_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.gen_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("algorithmic_progress"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .gen_byte_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("byte_constraint_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .gen_auto_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("automaton_trace_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .gen_sandbox_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("sandbox_escape_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            let low = trimmed.to_ascii_lowercase();
            if (low.contains("protocol") || low.contains("handshake") || low.contains("uds") || low.contains("did ") || low.contains("can id") || low.contains("packet"))
                && (low.contains("0x") || low.contains("verified") || low.contains("decoded") || low.contains("accepted"))
            {
                out.push((
                    String::from("protocol_state_progress"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if (low.contains("rmse")
                || low.contains("parity_diff")
                || low.contains("ms/rollout")
                || low.contains("lap_time")
                || low.contains("max_ey")
                || low.contains("sysid"))
                && (low.contains('=')
                    || low.contains("valid")
                    || low.contains("verified")
                    || low.contains("ok"))
            {
                out.push((
                    String::from("simulation_control_progress"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 6 {
                break;
            }
        }
        out
    }
}
