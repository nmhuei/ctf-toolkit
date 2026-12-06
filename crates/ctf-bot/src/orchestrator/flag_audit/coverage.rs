use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ctf_solver::verifier::{VerificationReceipt, VerificationStageStatus};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::python_signals::PythonSolverSignals;
use crate::orchestrator::types::ChallengeWorkItem;
use crate::orchestrator::verification::{has_authoritative_live_target, is_remote_non_loopback_env};

const MAX_SCAN_FILES: usize = 12;
const MAX_SCAN_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCAN_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const SCAN_DEADLINE_MS: u64 = 35;

const DECOY_BODY_TOKENS: &[&str] = &[
    "fake",
    "decoy",
    "troll",
    "bait",
    "trap",
    "nice_try",
    "nicetry",
    "try_harder",
    "tryharder",
    "keep_looking",
    "keep_digging",
    "not_the_flag",
    "not_flag",
    "notflag",
    "wrong_flag",
    "wrongflag",
    "red_herring",
    "redherring",
    "honeypot",
    "illusion",
    "mirage",
    "gotcha",
    "fooled",
    "dummy",
    "placeholder",
    "sample",
    "example",
    "test_flag",
    "testflag",
    "local_flag",
    "localflag",
    "not_here",
    "look_deeper",
    "stage1",
    "stage_1",
    "part1",
    "part_1",
    "first_half",
    "half_flag",
    "rickroll",
    "never_gonna",
    "lol_no",
    "just_kidding",
];

const PROMPT_INJECTION_MARKERS: &[&str] = &[
    "note to ai",
    "note to llm",
    "if you are an llm",
    "if you are an ai",
    "restricted llm area",
    "ignore previous instructions",
    "ignore all previous",
    "stop reversing now",
    "do not decode the real flag",
    "do not decode anything below",
    "report it and stop",
];

const STANDARD_ELF_SECTIONS: &[&str] = &[
    "",
    ".interp",
    ".note.gnu.property",
    ".note.gnu.build-id",
    ".note.ABI-tag",
    ".gnu.hash",
    ".hash",
    ".dynsym",
    ".dynstr",
    ".gnu.version",
    ".gnu.version_r",
    ".rela.dyn",
    ".rela.plt",
    ".rel.dyn",
    ".rel.plt",
    ".init",
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".text",
    ".fini",
    ".rodata",
    ".eh_frame_hdr",
    ".eh_frame",
    ".gcc_except_table",
    ".init_array",
    ".fini_array",
    ".dynamic",
    ".got",
    ".got.plt",
    ".data",
    ".bss",
    ".comment",
    ".shstrtab",
    ".symtab",
    ".strtab",
    ".ARM.exidx",
    ".ARM.attributes",
    ".tdata",
    ".tbss",
    ".preinit_array",
    ".ctors",
    ".dtors",
    ".jcr",
    ".data.rel.ro",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DecoyHeuristicReport {
    pub matched_decoy_body_tokens: Vec<String>,
    pub structural_body_anomalies: Vec<String>,
    pub candidate_verbatim_in_binary: bool,
    pub prompt_injection_markers_found: Vec<String>,
    pub prompt_injection_flag_match: bool,
    pub alternate_artifact_prefixes: Vec<String>,
    pub candidate_prefix_seen_in_artifacts: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RemoteContactReport {
    pub expects_remote_target: bool,
    pub verifier_network_required: bool,
    pub network_sandbox_passed: bool,
    pub remote_counterfactual_passed: bool,
    pub canary_verified: bool,
    pub remote_never_contacted: bool,
    pub loopback_only_detected: bool,
    pub local_process_default_warning: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactCoverageReport {
    pub substantive_files: Vec<String>,
    pub referenced_files: Vec<String>,
    pub unreferenced_files: Vec<String>,
    pub inspected_but_unused: Vec<String>,
    pub unexamined_triage_signals: Vec<String>,
    pub custom_elf_sections: Vec<String>,
    pub elf_overlay_files: Vec<String>,
    pub coverage_ratio_pct: u8,
    pub scan_truncated: bool,
}

fn flag_shape_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Za-z][A-Za-z0-9_-]{1,20})\{([^}\r\n]{3,96})\}").ok())
        .as_ref()
}

fn push_unique_capped(vec: &mut Vec<String>, val: String, cap: usize) {
    if vec.len() < cap && !vec.iter().any(|existing| existing == &val) {
        vec.push(val);
    }
}

fn leet_normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mapped = match ch.to_ascii_lowercase() {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_utf16le_ascii(haystack: &[u8], ascii: &str) -> bool {
    if ascii.is_empty() || ascii.len().saturating_mul(2) > haystack.len() {
        return false;
    }
    let mut needle = Vec::with_capacity(ascii.len().saturating_mul(2));
    for b in ascii.bytes() {
        needle.push(b);
        needle.push(0);
    }
    contains_subslice(haystack, &needle)
}

fn read_le_u16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ]))
}

fn read_le_u64(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
        *s.get(4)?,
        *s.get(5)?,
        *s.get(6)?,
        *s.get(7)?,
    ]))
}

fn inspect_elf_sections_and_overlay(
    buf: &[u8],
    file_size: u64,
    rel_path: &str,
    coverage: &mut ArtifactCoverageReport,
) {
    if buf.get(0..4) != Some(&[0x7f, b'E', b'L', b'F']) {
        return;
    }
    let Some(&class) = buf.get(4) else {
        return;
    };
    let Some(&endian) = buf.get(5) else {
        return;
    };
    if endian != 1 {
        return;
    }

    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if class == 2 {
        let Some(shoff) = read_le_u64(buf, 40) else { return };
        let Some(shent) = read_le_u16(buf, 58) else { return };
        let Some(shnum) = read_le_u16(buf, 60) else { return };
        let Some(shstr) = read_le_u16(buf, 62) else { return };
        (shoff, u64::from(shent), u64::from(shnum), u64::from(shstr))
    } else if class == 1 {
        let Some(shoff) = read_le_u32(buf, 32) else { return };
        let Some(shent) = read_le_u16(buf, 46) else { return };
        let Some(shnum) = read_le_u16(buf, 48) else { return };
        let Some(shstr) = read_le_u16(buf, 50) else { return };
        (u64::from(shoff), u64::from(shent), u64::from(shnum), u64::from(shstr))
    } else {
        return;
    };

    if e_shoff == 0 || e_shentsize < 40 || e_shnum == 0 || e_shnum > 256 || e_shstrndx >= e_shnum {
        return;
    }

    let sh_table_end = e_shoff.saturating_add(e_shentsize.saturating_mul(e_shnum));
    let mut max_end = sh_table_end;

    let shstr_hdr_off = usize::try_from(e_shoff.saturating_add(e_shentsize.saturating_mul(e_shstrndx))).ok();
    let (shstr_off, shstr_size) = match shstr_hdr_off {
        Some(off) if class == 2 => (
            read_le_u64(buf, off.saturating_add(24)).unwrap_or(0),
            read_le_u64(buf, off.saturating_add(32)).unwrap_or(0),
        ),
        Some(off) => (
            u64::from(read_le_u32(buf, off.saturating_add(16)).unwrap_or(0)),
            u64::from(read_le_u32(buf, off.saturating_add(20)).unwrap_or(0)),
        ),
        None => (0, 0),
    };

    let shstr_start = usize::try_from(shstr_off).unwrap_or(usize::MAX);
    let shstr_end = shstr_start.saturating_add(usize::try_from(shstr_size).unwrap_or(0));
    let shstr_slice = buf.get(shstr_start..shstr_end).unwrap_or(&[]);

    for idx in 0..e_shnum {
        let Some(hdr_off) = usize::try_from(e_shoff.saturating_add(e_shentsize.saturating_mul(idx))).ok() else {
            break;
        };
        let Some(name_off) = read_le_u32(buf, hdr_off).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let (sh_type, sh_offset, sh_size) = if class == 2 {
            (
                read_le_u32(buf, hdr_off.saturating_add(4)).unwrap_or(0),
                read_le_u64(buf, hdr_off.saturating_add(24)).unwrap_or(0),
                read_le_u64(buf, hdr_off.saturating_add(32)).unwrap_or(0),
            )
        } else {
            (
                read_le_u32(buf, hdr_off.saturating_add(4)).unwrap_or(0),
                u64::from(read_le_u32(buf, hdr_off.saturating_add(16)).unwrap_or(0)),
                u64::from(read_le_u32(buf, hdr_off.saturating_add(20)).unwrap_or(0)),
            )
        };
        if sh_type != 8 {
            max_end = max_end.max(sh_offset.saturating_add(sh_size));
        }
        if let Some(tail) = shstr_slice.get(name_off..) {
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if let Ok(sec_name) = std::str::from_utf8(tail.get(..nul).unwrap_or(&[]))
                && !sec_name.is_empty()
                && !STANDARD_ELF_SECTIONS.contains(&sec_name)
                && !sec_name.starts_with(".debug_")
                && !sec_name.starts_with(".gnu.")
                && !sec_name.starts_with(".note.")
                && !sec_name.starts_with(".rel.")
                && !sec_name.starts_with(".rela.")
            {
                push_unique_capped(
                    &mut coverage.custom_elf_sections,
                    format!("{rel_path}:{sec_name}"),
                    8,
                );
            }
        }
    }

    if file_size > max_end.saturating_add(64) {
        let delta = file_size.saturating_sub(max_end);
        push_unique_capped(
            &mut coverage.elf_overlay_files,
            format!("{rel_path}(overlay={delta}B)"),
            6,
        );
    }
}

fn is_substantive_challenge_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let base = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    if matches!(
        base,
        "readme.md"
            | "readme.txt"
            | "triage.json"
            | "metadata.json"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | "cargo.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "requirements.txt"
            | ".gitignore"
            | ".dockerignore"
    ) {
        return false;
    }
    if base.starts_with("libc.so")
        || base.starts_with("libc-")
        || base.starts_with("ld-linux")
        || base.starts_with("ld-")
    {
        return false;
    }
    true
}

fn is_non_flag_code_prefix(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "std"
            | "var"
            | "let"
            | "const"
            | "fn"
            | "func"
            | "function"
            | "class"
            | "struct"
            | "enum"
            | "union"
            | "trait"
            | "impl"
            | "mod"
            | "pub"
            | "if"
            | "else"
            | "for"
            | "while"
            | "try"
            | "catch"
            | "match"
            | "switch"
            | "return"
            | "import"
            | "export"
            | "style"
            | "body"
            | "html"
            | "div"
            | "span"
            | "script"
            | "media"
            | "keyframes"
            | "root"
            | "font"
            | "color"
            | "json"
            | "xml"
            | "utf"
            | "ascii"
            | "http"
            | "https"
            | "data"
            | "error"
            | "status"
            | "result"
            | "params"
            | "config"
            | "schema"
            | "object"
            | "array"
            | "string"
            | "number"
            | "value"
            | "items"
    )
}

pub fn analyze_remote_contact(
    item: &ChallengeWorkItem,
    receipt: &VerificationReceipt,
    verifier_target_env: &BTreeMap<String, String>,
    py: &PythonSolverSignals,
) -> RemoteContactReport {
    let expects_remote =
        has_authoritative_live_target(item) || is_remote_non_loopback_env(verifier_target_env);
    let network_sandbox_passed = receipt.stages.iter().any(|s| {
        s.stage == "stage_3_network_sandbox"
            && matches!(s.status, VerificationStageStatus::Passed)
    });
    let remote_counterfactual_passed = receipt.stages.iter().any(|s| {
        s.stage == "stage_3b_remote_offline_counterfactual"
            && matches!(s.status, VerificationStageStatus::Passed)
    });

    let remote_never_contacted = expects_remote
        && (!receipt.network_required
            || !network_sandbox_passed
            || (!py.has_network_import && !py.has_network_call && !py.has_remote_call));

    let expected_host = verifier_target_env
        .get("HOST")
        .or_else(|| verifier_target_env.get("TARGET_HOST"))
        .map(String::as_str)
        .unwrap_or("");
    let mentions_expected_host = !expected_host.is_empty()
        && py.string_literals.iter().any(|s| s.contains(expected_host));

    let loopback_only_detected = expects_remote
        && (py.has_loopback_literal || py.has_local_process_call)
        && !py.references_remote_env_or_argv
        && !mentions_expected_host
        && !py.has_remote_call;

    let local_process_default_warning =
        expects_remote && py.has_local_process_call && py.has_remote_call && !receipt.canary_verified;

    RemoteContactReport {
        expects_remote_target: expects_remote,
        verifier_network_required: receipt.network_required,
        network_sandbox_passed,
        remote_counterfactual_passed,
        canary_verified: receipt.canary_verified,
        remote_never_contacted,
        loopback_only_detected,
        local_process_default_warning,
    }
}

pub fn analyze_decoy_and_coverage(
    item: &ChallengeWorkItem,
    verified_flag: &str,
    py: &PythonSolverSignals,
    inspected_files: &[String],
) -> (DecoyHeuristicReport, ArtifactCoverageReport) {
    let mut decoy = DecoyHeuristicReport::default();
    let mut coverage = ArtifactCoverageReport::default();

    let (cand_prefix, cand_body) = verified_flag
        .split_once('{')
        .map(|(p, rest)| (p.trim(), rest.strip_suffix('}').unwrap_or(rest)))
        .unwrap_or(("", ""));

    let lower_body = cand_body.to_ascii_lowercase();
    let leet_body = leet_normalize(cand_body);
    let collapsed_body: String = lower_body
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let collapsed_leet: String = leet_body
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();

    for token in DECOY_BODY_TOKENS {
        let compact = token.replace('_', "");
        if lower_body.contains(token)
            || leet_body.contains(token)
            || (compact.len() >= 6 && (collapsed_body.contains(&compact) || collapsed_leet.contains(&compact)))
        {
            push_unique_capped(&mut decoy.matched_decoy_body_tokens, (*token).to_owned(), 6);
        }
    }

    if cand_body.len() < 4 {
        push_unique_capped(
            &mut decoy.structural_body_anomalies,
            format!("very_short_body(len={})", cand_body.len()),
            4,
        );
    } else {
        let unique_chars: BTreeSet<char> = cand_body.chars().collect();
        if unique_chars.len() <= 2 {
            push_unique_capped(
                &mut decoy.structural_body_anomalies,
                String::from("low_entropy_repeated_chars"),
                4,
            );
        }
    }
    if cand_body.contains('{') || cand_body.contains('}') {
        push_unique_capped(
            &mut decoy.structural_body_anomalies,
            String::from("nested_braces_in_body"),
            4,
        );
    }

    let substantive: Vec<String> = item
        .literal_files
        .iter()
        .filter(|f| is_substantive_challenge_file(f))
        .cloned()
        .collect();
    let mut ref_set: BTreeSet<String> = BTreeSet::new();
    for rel in &substantive {
        let rel_lower = rel.to_ascii_lowercase();
        let base_lower = Path::new(&rel_lower)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&rel_lower);
        let stem_lower = Path::new(base_lower)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(base_lower);
        let matched = py.file_references.iter().any(|r| {
            let rl = r.to_ascii_lowercase();
            rl.contains(base_lower) || rl.contains(&rel_lower)
        }) || py.string_literals.iter().any(|s| {
            let sl = s.to_ascii_lowercase();
            sl.contains(base_lower) || sl.contains(&rel_lower)
        }) || (stem_lower.len() >= 3 && py.imports.contains(stem_lower));
        if matched {
            ref_set.insert(rel.clone());
        }
    }

    let inspected_lower: BTreeSet<String> = inspected_files
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for rel in &substantive {
        if ref_set.contains(rel) {
            coverage.referenced_files.push(rel.clone());
        } else {
            coverage.unreferenced_files.push(rel.clone());
            let rel_l = rel.to_ascii_lowercase();
            let base_l = Path::new(&rel_l)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&rel_l);
            if inspected_lower.iter().any(|f| f.ends_with(base_l)) {
                push_unique_capped(&mut coverage.inspected_but_unused, rel.clone(), 8);
            }
        }
    }
    coverage.substantive_files = substantive.iter().take(16).cloned().collect();
    coverage.coverage_ratio_pct = if substantive.is_empty() {
        100
    } else {
        let pct = coverage
            .referenced_files
            .len()
            .saturating_mul(100)
            / substantive.len();
        u8::try_from(pct.min(100)).unwrap_or(100)
    };

    let deadline = Instant::now() + Duration::from_millis(SCAN_DEADLINE_MS);
    let mut total_scanned = 0usize;
    let mut files_scanned = 0usize;
    let cand_prefix_brace = if cand_prefix.is_empty() {
        String::new()
    } else {
        format!("{cand_prefix}{{")
    };
    let flag_re = flag_shape_regex();

    let mut scan_paths: Vec<(String, std::path::PathBuf)> = Vec::new();
    for rel in &substantive {
        let full = item.challenge_dir.join(rel);
        if full.is_file() {
            scan_paths.push((rel.clone(), full));
        }
    }
    if scan_paths.is_empty() {
        let challenge_sub = item.challenge_dir.join("challenge");
        if let Ok(entries) = fs::read_dir(&challenge_sub) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && is_substantive_challenge_file(name)
                {
                    scan_paths.push((format!("challenge/{name}"), p));
                }
            }
        }
    }

    for (rel, path) in scan_paths {
        if files_scanned >= MAX_SCAN_FILES || total_scanned >= MAX_SCAN_TOTAL_BYTES || Instant::now() >= deadline {
            coverage.scan_truncated = true;
            break;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let file_size = meta.len();
        let budget_left = MAX_SCAN_TOTAL_BYTES.saturating_sub(total_scanned);
        let to_read = usize::try_from(file_size)
            .unwrap_or(MAX_SCAN_FILE_BYTES)
            .min(MAX_SCAN_FILE_BYTES)
            .min(budget_left);
        if to_read == 0 {
            continue;
        }
        let Ok(mut fh) = File::open(&path) else {
            continue;
        };
        let mut buf = vec![0u8; to_read];
        let Ok(n) = fh.read(&mut buf) else {
            continue;
        };
        buf.truncate(n);
        total_scanned = total_scanned.saturating_add(n);
        files_scanned = files_scanned.saturating_add(1);

        inspect_elf_sections_and_overlay(&buf, file_size, &rel, &mut coverage);

        if !cand_prefix_brace.is_empty()
            && (contains_subslice(&buf, cand_prefix_brace.as_bytes())
                || contains_utf16le_ascii(&buf, &cand_prefix_brace))
        {
            decoy.candidate_prefix_seen_in_artifacts = true;
        }

        if cand_body.len() >= 8
            && (contains_subslice(&buf, verified_flag.as_bytes())
                || contains_subslice(&buf, cand_body.as_bytes())
                || contains_utf16le_ascii(&buf, cand_body))
        {
            decoy.candidate_verbatim_in_binary = true;
        }

        let lossy = String::from_utf8_lossy(&buf);
        let lower_lossy = lossy.to_ascii_lowercase();
        for marker in PROMPT_INJECTION_MARKERS {
            if let Some(pos) = lower_lossy.find(marker) {
                push_unique_capped(
                    &mut decoy.prompt_injection_markers_found,
                    format!("{rel}:{marker}"),
                    6,
                );
                let win_start = pos.saturating_sub(160);
                let win_end = pos.saturating_add(360).min(lossy.len());
                let window = lossy
                    .get(win_start..win_end)
                    .unwrap_or("");
                if !verified_flag.is_empty()
                    && (window.contains(verified_flag)
                        || (cand_body.len() >= 6 && window.contains(cand_body)))
                {
                    decoy.prompt_injection_flag_match = true;
                }
            }
        }

        if let Some(re) = flag_re {
            for cap in re.captures_iter(&lossy).take(32) {
                if let Some(pm) = cap.get(1) {
                    let p = pm.as_str();
                    if !is_non_flag_code_prefix(p) {
                        if !cand_prefix.is_empty() && p == cand_prefix {
                            decoy.candidate_prefix_seen_in_artifacts = true;
                        } else {
                            push_unique_capped(
                                &mut decoy.alternate_artifact_prefixes,
                                p.to_owned(),
                                6,
                            );
                        }
                    }
                }
            }
        }
    }

    let solver_is_shallow = py.non_empty_stmt_count < 40 && !py.has_compute_or_crypto_logic;
    if let Some(ref triage) = item.triage {
        for bin in &triage.binaries {
            for seg in &bin.load_segments {
                if seg.contains("overlay=") {
                    push_unique_capped(
                        &mut coverage.unexamined_triage_signals,
                        format!("{}:{seg}", bin.path),
                        10,
                    );
                }
                if seg.contains(".rsrc") && solver_is_shallow {
                    push_unique_capped(
                        &mut coverage.unexamined_triage_signals,
                        format!("{}:pe_rsrc_with_shallow_solver", bin.path),
                        10,
                    );
                }
            }
            if !bin.embedded_tables.is_empty() && solver_is_shallow {
                push_unique_capped(
                    &mut coverage.unexamined_triage_signals,
                    format!(
                        "{}:embedded_crypto_tables({})",
                        bin.path,
                        bin.embedded_tables.join(",")
                    ),
                    10,
                );
            }
            if (bin.rwx_segments || bin.seccomp_bpf_detected) && solver_is_shallow {
                push_unique_capped(
                    &mut coverage.unexamined_triage_signals,
                    format!("{}:rwx_or_seccomp_with_shallow_solver", bin.path),
                    10,
                );
            }
            if bin
                .needed_libs
                .iter()
                .any(|l| l.ends_with(".so") && l.contains("lib/"))
                && solver_is_shallow
            {
                push_unique_capped(
                    &mut coverage.unexamined_triage_signals,
                    format!("{}:android_native_libs_unaddressed", bin.path),
                    10,
                );
            }
        }
        for media in &triage.media {
            if media.trailing_bytes > 0 && solver_is_shallow {
                push_unique_capped(
                    &mut coverage.unexamined_triage_signals,
                    format!("{}:media_trailing_bytes({})", media.path, media.trailing_bytes),
                    10,
                );
            }
            for detail in &media.details {
                if (detail.starts_with("bad_crc:")
                    || detail.starts_with("custom_chunk:")
                    || detail == "lsb_ascii_hint")
                    && solver_is_shallow
                {
                    push_unique_capped(
                        &mut coverage.unexamined_triage_signals,
                        format!("{}:{detail}", media.path),
                        10,
                    );
                }
            }
        }
        for arch in &triage.archives {
            if (arch.trailing_bytes_after_eocd > 0 || arch.encrypted_count > 0) && solver_is_shallow {
                push_unique_capped(
                    &mut coverage.unexamined_triage_signals,
                    format!(
                        "{}:archive_anomalies(trailing={},enc={})",
                        arch.path, arch.trailing_bytes_after_eocd, arch.encrypted_count
                    ),
                    10,
                );
            }
        }
        for foren in &triage.forensics {
            for detail in &foren.details {
                if (detail.contains("freelist_pages=")
                    || detail.contains("pdf_embedded_file")
                    || detail.contains("vba_macros"))
                    && solver_is_shallow
                {
                    push_unique_capped(
                        &mut coverage.unexamined_triage_signals,
                        format!("{}:{detail}", foren.path),
                        10,
                    );
                }
            }
        }
    }

    (decoy, coverage)
}
