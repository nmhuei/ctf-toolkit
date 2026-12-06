use std::sync::OnceLock;

use ctf_core::models::BinaryFormat;
use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, contains_ascii_word,
    current_observed_files_lower, has_live_target_endpoint, push_unique, read_bounded_text_files,
};

const REVERSE_BINS: &[&str] = &[
    "python3", "file", "readelf", "objdump", "nm", "strings", "gdb", "r2", "rizin", "strace",
    "ltrace", "unzip", "7z", "tesseract", "wasm2wat", "jadx", "apktool", "upx",
];
const REVERSE_PY: &[&str] = &[
    "z3",
    "capstone",
    "unicorn",
    "angr",
    "sympy",
    "pillow",
    "numpy",
    "pyelftools",
    "pytesseract",
    "opencv",
    "pefile",
];

struct ReverseRegexes {
    validator_sig: Option<Regex>,
    table_sig: Option<Regex>,
    inverted_sig: Option<Regex>,
    vm_sig: Option<Regex>,
    parity_sig: Option<Regex>,
    ocr_sig: Option<Regex>,
    crc32_sig: Option<Regex>,
    symbol_sig: Option<Regex>,
}

fn reverse_regexes() -> &'static ReverseRegexes {
    static RE: OnceLock<ReverseRegexes> = OnceLock::new();
    RE.get_or_init(|| ReverseRegexes {
        validator_sig: Regex::new(
            r"(?i)\b(validator\s+(?:at|func|located)|check_flag|verify_input|expected\s+len(?:gth)?\s*=\s*\d+)\b",
        )
        .ok(),
        table_sig: Regex::new(
            r"(?i)\b(rodata\s+table|s-?box\s+extracted|target\s+bytes\s+extracted|lookup\s+table)\b",
        )
        .ok(),
        inverted_sig: Regex::new(
            r"(?i)\b(z3\s+sat|sat\s+model\s+found|inverse\s+verified|local\s+validator\s+accepted)\b",
        )
        .ok(),
        vm_sig: Regex::new(
            r"(?i)\b(vm\s+opcodes?\s+mapped|bytecode\s+disassembled|dispatcher\s+decoded)\b",
        )
        .ok(),
        parity_sig: Regex::new(
            r"(?i)\b(forward[_\s]?parity|parity\s+(?:ok|verified|100%)|synthetic\s+probes?\s+match(?:ed)?|round[- ]?trip\s+parity)\b",
        )
        .ok(),
        ocr_sig: Regex::new(
            r"(?i)\b(ocr[_\s]?(?:ok|verified|decoded)|tesseract\s+(?:decoded|output|verified))\b",
        )
        .ok(),
        crc32_sig: Regex::new(
            r"(?i)\b(crc32\s+(?:inverted|recovered|preimage|matched)|checksum_preimage\s+verified)\b",
        )
        .ok(),
        symbol_sig: Regex::new(
            r"(?i)\b(symbol\s+located|user\s+func(?:tion)?\s+at\s+0x[0-9a-f]+|gopclntab\s+parsed|xref\s+found\s+at\s+0x[0-9a-f]+)\b",
        )
        .ok(),
    })
}

pub struct ReverseStrategy;

impl CategoryStrategy for ReverseStrategy {
    fn category(&self) -> &'static str {
        "reverse"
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
            stall_token_multiplier_pct: 115,
            escalation_ladder: vec![
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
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
            read_bounded_text_files(input.challenge_dir, input.literal_files, 10, 32 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let mut complexity_checks = Vec::new();

        let observed_files = current_observed_files_lower(input.literal_files);
        let mime_matches = |needles: &[&str]| -> bool {
            input.triage.is_some_and(|t| {
                t.detected_mime_types.iter().any(|m| {
                    let ml = m.to_ascii_lowercase();
                    needles.iter().any(|n| ml.contains(n))
                })
            })
        };

        let has_wasm = observed_files.iter().any(|f| f.ends_with(".wasm"))
            || mime_matches(&["wasm"])
            || lower.contains("webassembly");
        let has_pyc = observed_files.iter().any(|f| f.ends_with(".pyc"));
        let has_apk_jar = observed_files.iter().any(|f| {
            f.ends_with(".apk")
                || f.ends_with(".dex")
                || f.ends_with(".jar")
                || f.ends_with(".class")
        }) || mime_matches(&["android", "java-archive"]);
        let has_vm = lower.contains("opcode")
            || lower.contains("bytecode")
            || lower.contains("virtual machine")
            || lower.contains("dispatcher");
        let has_packed = contains_any_ascii_word(
            &lower,
            &["upx", "packed", "vmprotect", "themida", "mpress"],
        ) || lower.contains("pyinstaller")
            || lower.contains("obfuscat");
        let has_image_media = observed_files.iter().any(|f| {
            f.ends_with(".png")
                || f.ends_with(".bmp")
                || f.ends_with(".jpg")
                || f.ends_with(".jpeg")
                || f.ends_with(".wav")
        }) || input.triage.is_some_and(|t| !t.media.is_empty())
            || mime_matches(&["image/", "audio/"])
            || lower.contains("scrambl")
            || lower.contains("scrombl")
            || lower.contains("flag_image")
            || lower.contains(".png");
        let has_archive = observed_files
            .iter()
            .any(|f| f.ends_with(".zip") || f.ends_with(".7z") || f.ends_with(".rar"))
            || input.triage.is_some_and(|t| !t.archives.is_empty())
            || mime_matches(&["zip", "7z", "rar"])
            || lower.contains(".zip");
        let has_windows_pe = observed_files
            .iter()
            .any(|f| f.ends_with(".exe") || f.ends_with(".dll"))
            || mime_matches(&["dosexec", "x-msdownload", "pe32"])
            || input
                .triage
                .is_some_and(|t| t.binaries.iter().any(|b| b.format == BinaryFormat::Pe));
        let has_pyinstaller = lower.contains("pyinstaller")
            || lower.contains("_mei")
            || lower.contains("mei\\x0c")
            || lower.contains("mei\x0c")
            || lower.contains("pyi-runtime-tmpdir")
            || lower.contains("pyi_rth_")
            || lower.contains("pyz-00.pyz")
            || input.triage.is_some_and(|t| {
                t.binaries.iter().any(|b| {
                    b.interesting_strings.iter().any(|s| {
                        let sl = s.to_ascii_lowercase();
                        sl.contains("pyinstaller")
                            || sl.contains("pyi-")
                            || sl.contains("_mei")
                            || s.contains("MEI\x0c")
                            || s.contains("MEI\\x0c")
                    })
                })
            });
        let has_over_5mib_bin = input
            .triage
            .is_some_and(|t| t.binaries.iter().any(|b| b.size_bytes > 5 * 1024 * 1024));
        let has_rust_or_large_bin = observed_files
            .iter()
            .any(|f| f.ends_with(".rustc_info.json") || f.ends_with("cargo.toml"))
            || contains_ascii_word(&lower, "rustc")
            || lower.contains("core::panicking")
            || lower.contains(".gopclntab")
            || lower.contains("go.buildid")
            || lower.contains("runtime.main")
            || input.triage.is_some_and(|t| {
                t.binaries.iter().any(|b| {
                    b.size_bytes >= 2_000_000
                        || !b.detected_crates.is_empty()
                        || b.language.as_deref().is_some_and(|l| {
                            let ll = l.to_ascii_lowercase();
                            ll.contains("rust") || ll.contains("go")
                        })
                        || b.interesting_strings.iter().any(|s| {
                            let sl = s.to_ascii_lowercase();
                            sl.contains("core::panicking")
                                || sl.contains(".gopclntab")
                                || sl.contains("rustc")
                                || sl.contains("go.buildid")
                        })
                })
            });

        if has_wasm {
            push_unique(&mut sub_archetypes, String::from("wasm_binary"));
        }
        if has_pyc {
            push_unique(&mut sub_archetypes, String::from("python_bytecode"));
            push_unique(
                &mut static_facts,
                String::from("Python .pyc bytecode detected: disassemble directly with Python `marshal` + `dis`."),
            );
        }
        if has_windows_pe {
            push_unique(&mut sub_archetypes, String::from("windows_pe"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Windows PE executable/DLL detected: inspect sections, imports/exports, and resources via Python `pefile`, targeted `capstone`/`r2 -n` disassembly of specific functions, and `strings` rather than assuming native Linux execution.",
                ),
            );
        }
        if has_pyinstaller {
            push_unique(&mut sub_archetypes, String::from("pyinstaller_bundle"));
            push_unique(
                &mut static_facts,
                String::from(
                    "PyInstaller bundle detected: parse the MEI CArchive cookie and extract embedded PYZ/.pyc bytecode cleanly in Python (zlib + marshal + dis) without executing untrusted binaries.",
                ),
            );
        }
        if has_apk_jar {
            push_unique(&mut sub_archetypes, String::from("jvm_or_android"));
        }
        if has_vm {
            push_unique(&mut sub_archetypes, String::from("custom_vm"));
        }
        if has_packed {
            push_unique(&mut sub_archetypes, String::from("packed_or_obfuscated"));
        }
        if has_rust_or_large_bin {
            push_unique(
                &mut sub_archetypes,
                String::from("large_rust_or_go_binary"),
            );
            push_unique(
                &mut static_facts,
                String::from(
                    "Large Rust/Go/static binary detected: Avoid full binary disassembly and NEVER run `r2 -AAA`/`rizin -AAA` on >5 MiB binaries; list user symbols via `nm -C <bin> | grep -vE ' (std|core|alloc|__)::'` (or for stripped binaries locate user code via core::panicking/crate string xrefs or `.gopclntab`) and disassemble only target functions.",
                ),
            );
        }
        if has_over_5mib_bin {
            push_unique(
                &mut complexity_checks,
                String::from(
                    "Binary exceeds 5 MiB: forbid `r2 -AAA` and `rizin -AAA` (full auto-analysis stalls/OOMs); use `r2 -n`/`rizin -n` or Python `pyelftools`/`capstone` targeting exact symbol or string-xref offsets.",
                ),
            );
        }
        if has_image_media {
            push_unique(&mut sub_archetypes, String::from("image_media_inversion"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Image/media artifact detected: invert pixel/channel transforms with PIL/numpy; if the flag is rendered visually in the recovered image, run local OCR (`tesseract <img.png> stdout --psm 6`) dynamically in solve.py without hardcoding.",
                ),
            );
        }
        if has_archive {
            push_unique(
                &mut sub_archetypes,
                String::from("archive_metadata_or_crc"),
            );
            push_unique(
                &mut static_facts,
                String::from(
                    "Archive artifact detected: inspect ZIP headers, per-entry CRC32, timestamps, extra fields, and comments via Python `zipfile` or `unzip -lv` (tiny 3-6 byte encrypted entries can often be inverted directly from their 32-bit CRC32).",
                ),
            );
        }
        if let Some(triage) = input.triage {
            if !triage.binaries.is_empty() {
                push_unique(&mut sub_archetypes, String::from("native_binary"));
            }
            for arch in &triage.archives {
                if arch.encrypted_count > 0 || !arch.header_anomalies.is_empty() {
                    push_unique(
                        &mut static_facts,
                        format!(
                            "Archive `{}` encryption check: verify ZIP GP flag bit 0 (fake-encryption mismatch between local header and central directory) and invert tiny encrypted entries via CRC32 (`checksum_preimage`).",
                            arch.path
                        ),
                    );
                }
            }
            for media in &triage.media {
                let has_crc_issue = media
                    .details
                    .iter()
                    .any(|d| d.to_ascii_lowercase().contains("bad_crc"));
                if media.trailing_bytes > 0 || has_crc_issue {
                    push_unique(
                        &mut static_facts,
                        format!(
                            "Media `{}` container anomaly detected: inspect trailing bytes and corrupted chunk CRCs directly in Python before pixel decoding.",
                            media.path
                        ),
                    );
                }
            }
            if !triage.ml.is_empty() {
                push_unique(&mut sub_archetypes, String::from("ml_model_reversing"));
                if triage.ml.iter().any(|m| m.unsafe_pickle) {
                    push_unique(
                        &mut static_facts,
                        String::from(
                            "Unsafe pickle ML artifact detected: do NOT call `pickle.load`/`torch.load` without `weights_only=True`; disassemble opcodes statically via `pickletools.dis()`.",
                        ),
                    );
                } else {
                    push_unique(
                        &mut static_facts,
                        String::from(
                            "ML model artifact detected: inspect layer weights and graph statically to recover encoded validation logic.",
                        ),
                    );
                }
            }
            if !triage.forensics.is_empty() {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Forensic container detected alongside target binary: extract embedded payloads cleanly before reversing.",
                    ),
                );
            }
            if triage.blockchain.is_some() {
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Smart-contract/bytecode artifact detected: inspect ABI selectors, storage layout, and bytecode dispatch statically.",
                    ),
                );
            }
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("static_inversion"));
        }

        push_unique(
            &mut complexity_checks,
            String::from("Prefer direct algebraic inversion or compact Z3 constraints over blind symbolic execution (avoid angr path explosion)."),
        );

        let has_native_bin = has_rust_or_large_bin
            || has_windows_pe
            || input.triage.is_some_and(|t| !t.binaries.is_empty());
        let mut recommended_tracks: Vec<String> = Vec::new();
        if has_native_bin {
            push_unique(
                &mut recommended_tracks,
                String::from(
                    "Track (Targeted Symbol, Xref & Table Recovery): locate user validator via `nm -C`, `.gopclntab`, or string xrefs and disassemble only target functions plus `.rodata` tables (no full dump, no `r2 -AAA` on >5 MiB binaries).",
                ),
            );
        }
        if has_vm || has_pyc || has_wasm || has_pyinstaller {
            push_unique(
                &mut recommended_tracks,
                String::from(
                    "Track (Bytecode / VM / Bundle Extraction): unpack PyInstaller MEI/PYZ, disassemble `.pyc` (`marshal`+`dis`), convert `.wasm` (`wasm2wat`), or map custom VM opcode handlers.",
                ),
            );
        }
        if has_image_media {
            push_unique(
                &mut recommended_tracks,
                String::from(
                    "Track (Image/Pixel Transform & Round-Trip Verification): extract exact pixel/channel permutation or PRNG logic, prove forward round-trip parity (`forward_parity` / `permutation_inverse`), and run dynamic `tesseract` OCR in solve.py if text is rendered visually.",
                ),
            );
        }
        if has_archive {
            push_unique(
                &mut recommended_tracks,
                String::from(
                    "Track (Archive Metadata, Fake-Encryption & CRC32 Inversion): inspect ZIP GP flags/anomalies, trailing bytes, and invert tiny encrypted entries via `checksum_preimage`.",
                ),
            );
        }
        if recommended_tracks.is_empty() {
            push_unique(
                &mut recommended_tracks,
                String::from(
                    "Track (Targeted Symbol & Table Recovery): locate user validator via `nm -C`, `.gopclntab`, or string xrefs and disassemble only target functions plus `.rodata` tables.",
                ),
            );
        }
        push_unique(
            &mut recommended_tracks,
            String::from(
                "Track (Stage-2 Forward-Model Parity): prove synthetic probes match the unmodified binary/artifact's forward transform (`forward_parity`) before attempting inversion.",
            ),
        );
        push_unique(
            &mut recommended_tracks,
            String::from(
                "Track (Algebraic & Bounded Z3 Inversion): invert forward byte/word operations closed-form or with bounded Z3 (`bitvector_system`, `permutation_inverse`) without blind angr explosion.",
            ),
        );
        push_unique(
            &mut recommended_tracks,
            String::from(
                "Track (Local Validator Oracle): confirm recovered input/artifact passes the unmodified local binary or reproduces exact round-trip parity with exit code 0.",
            ),
        );

        let recon_checklist = vec![
            String::from("Identify executable/bytecode format, entrypoints, strings, and exact validator function address or module."),
            String::from("Determine expected input length, forward transformation primitives, and exact byte offsets of constant tables in .rodata/.data."),
            String::from("Flag anti-debug/packing/VM layers and verify whether closed-form inversion or bounded Z3 solves within budget."),
        ];

        let (available_tools, missing_tools) = toolchain.partition_tools(REVERSE_BINS, REVERSE_PY);
        let planner_guidance = String::from(
            "Reverse engineering planning priority: separate targeted static disassembly/algebraic inversion (Slot 1) from Stage-2 Forward-Model Parity and Z3/differential tracing (Slot 2). Avoid full binary disassembly and unbounded symbolic execution.",
        );
        let prefer_escalate = has_vm
            || has_packed
            || has_image_media
            || has_archive
            || has_rust_or_large_bin
            || has_wasm
            || has_pyc
            || has_windows_pe
            || has_pyinstaller
            || has_apk_jar
            || input.triage.is_some_and(|t| !t.binaries.is_empty());

        CategoryPreAnalysis {
            category: String::from("reverse"),
            sub_archetypes,
            static_facts,
            recommended_tracks,
            complexity_checks,
            recon_checklist,
            available_tools,
            missing_tools,
            planner_guidance,
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_live_target_endpoint(input),
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(600),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = reverse_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.validator_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("validator_mapped"), trimmed.chars().take(120).collect()));
            }
            if re.table_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("table_extracted"), trimmed.chars().take(120).collect()));
            }
            if re.inverted_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("constraint_inverted"), trimmed.chars().take(120).collect()));
            }
            if re.vm_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("vm_opcodes_mapped"), trimmed.chars().take(120).collect()));
            }
            if re.parity_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("forward_parity_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.ocr_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("ocr_verified"), trimmed.chars().take(120).collect()));
            }
            if re.crc32_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("crc32_inverted"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.symbol_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("symbol_located"),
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
