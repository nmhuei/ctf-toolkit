use std::sync::OnceLock;

use ctf_core::models::RelroLevel;
use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, current_observed_files_lower, has_live_target_endpoint,
    merge_toolchain_partition, push_unique, read_bounded_text_files,
};

const PWN_BINS: &[&str] = &[
    "python3",
    "gdb",
    "readelf",
    "objdump",
    "nm",
    "strings",
    "file",
    "checksec",
    "gcc",
    "ld",
    "nasm",
    "strace",
    "ltrace",
    "patchelf",
    "qemu-system-x86_64",
];
const PWN_PY: &[&str] = &["capstone", "unicorn", "z3", "pyelftools"];

struct PwnRegexes {
    offset_sig: Option<Regex>,
    libc_sig: Option<Regex>,
    canary_sig: Option<Regex>,
    stage_ok_sig: Option<Regex>,
    seccomp_sig: Option<Regex>,
    libc_leak_sig: Option<Regex>,
    heap_leak_sig: Option<Regex>,
    rip_control_sig: Option<Regex>,
}

fn pwn_regexes() -> &'static PwnRegexes {
    static RE: OnceLock<PwnRegexes> = OnceLock::new();
    RE.get_or_init(|| PwnRegexes {
        offset_sig: Regex::new(
            r"(?i)\b(offset\s*(?:=|confirmed|found)\s*(?:0x[0-9a-f]+|\d+)|padding\s*=\s*\d+)\b",
        )
        .ok(),
        libc_sig: Regex::new(
            r"(?i)\b(libc[_\s]?base\s*[:=]\s*0x[0-9a-f]{8,16}|pie[_\s]?base\s*[:=]\s*0x[0-9a-f]{8,16})\b",
        )
        .ok(),
        canary_sig: Regex::new(r"(?i)\b(canary\s*[:=]\s*0x[0-9a-f]{8,16})\b").ok(),
        stage_ok_sig: Regex::new(r"\bS[123]_[A-Z0-9_]+_OK\b").ok(),
        seccomp_sig: Regex::new(
            r"(?i)\b(seccomp[_\s]?(?:dumped|mapped|rules|filter|allowlist)|bpf\s+rules\s+dumped|orw\s+chain\s+verified)\b",
        )
        .ok(),
        libc_leak_sig: Regex::new(
            r"(?i)\b(libc[_\s]?leak\s*[:=]?\s*0x[0-9a-f]+|leaked\s+libc|puts@got\s+leaked|glibc\s+leak\s+0x[0-9a-f]+)\b",
        )
        .ok(),
        heap_leak_sig: Regex::new(
            r"(?i)\b(heap[_\s]?(?:leak|base)\s*[:=]?\s*0x[0-9a-f]+|tcache[_\s]?(?:key|ptr)\s+leaked|safe[- ]linking\s+key\s+recovered)\b",
        )
        .ok(),
        rip_control_sig: Regex::new(
            r"(?i)\b(rip[_\s]?control|saved\s+rip\s+overwritten|rop\s+chain\s+verified|shellcode\s+(?:verified|ok)|ret2\w+\s+verified)\b",
        )
        .ok(),
    })
}

fn parse_glibc_version(raw: &str) -> Option<(u32, u32)> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i).is_some_and(u8::is_ascii_digit) {
            let start = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i = i.saturating_add(1);
            }
            if bytes.get(i) == Some(&b'.') {
                let maj_str = raw.get(start..i).unwrap_or("");
                let min_start = i.saturating_add(1);
                let mut min_end = min_start;
                while bytes.get(min_end).is_some_and(u8::is_ascii_digit) {
                    min_end = min_end.saturating_add(1);
                }
                if min_end > min_start
                    && let (Ok(maj), Ok(min)) = (
                        maj_str.parse::<u32>(),
                        raw.get(min_start..min_end).unwrap_or("").parse::<u32>(),
                    )
                    && maj == 2
                    && (15..=99).contains(&min)
                {
                    return Some((maj, min));
                }
            }
        } else {
            i = i.saturating_add(1);
        }
    }
    None
}

fn is_loader_filename(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let base = norm
        .rsplit('/')
        .next()
        .unwrap_or(norm.as_str())
        .to_ascii_lowercase();
    base.starts_with("ld-linux")
        || base.starts_with("ld-2.")
        || base == "ld.so"
        || (base.starts_with("ld-") && base.contains(".so"))
}

fn is_support_runtime_binary(path: &str, role: Option<&str>) -> bool {
    if let Some(r) = role {
        let rl = r.trim().to_ascii_lowercase();
        if matches!(
            rl.as_str(),
            "libc" | "loader" | "ld" | "shared_lib" | "shared_library" | "library"
        ) {
            return true;
        }
    }
    let norm = path.replace('\\', "/");
    let base = norm
        .rsplit('/')
        .next()
        .unwrap_or(norm.as_str())
        .to_ascii_lowercase();
    base.contains("libc.so") || is_loader_filename(path) || base.contains("libstdc++")
}

pub struct PwnStrategy;

impl CategoryStrategy for PwnStrategy {
    fn category(&self) -> &'static str {
        "pwn"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 14,
                l1_warn_threshold: 3,
                l1_break_threshold: 5,
                l2_window: 16,
                l2_skeleton_repeat_threshold: 6,
                monologue_threshold: 3,
                l3_failure_repeat_threshold: 4,
                l3_window: 10,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 115,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-neon-high"),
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
        let mut has_glibc = observed_files
            .iter()
            .any(|f| f.contains("libc.so") || is_loader_filename(f));
        let has_compose = observed_files.iter().any(|f| {
            let name = f.rsplit('/').next().unwrap_or(f.as_str());
            matches!(
                name,
                "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
            )
        }) || input
            .triage
            .and_then(|t| t.container.as_ref())
            .is_some_and(|c| !c.services.is_empty());
        let has_remote = has_live_target_endpoint(input);

        let mut triage_has_seccomp = false;
        let mut triage_has_heap = false;
        let mut triage_has_rwx = false;
        let mut has_statically_linked = false;
        let mut has_cross_arch = false;
        let mut has_runtime_mismatch = false;
        let mut max_glibc_version: Option<(u32, u32)> = None;
        let mut bundled_loader_path: Option<String> = input
            .literal_files
            .iter()
            .find(|f| is_loader_filename(f))
            .cloned();
        let mut primary_target_path: Option<String> = None;

        if let Some(triage) = input.triage {
            if let Some(container) = triage.container.as_ref()
                && container.runtime_libc_mismatch
            {
                has_runtime_mismatch = true;
                push_unique(&mut sub_archetypes, String::from("runtime_libc_mismatch"));
                push_unique(
                    &mut static_facts,
                    String::from(
                        "Container/host glibc mismatch detected: test locally inside the challenge container or extract the exact container libc/loader into `scratch/` so offsets match remote.",
                    ),
                );
            }
            for bin in &triage.binaries {
                let is_support = is_support_runtime_binary(&bin.path, bin.role.as_deref());
                let path_low = bin.path.to_ascii_lowercase();
                let role_low = bin
                    .role
                    .as_deref()
                    .map(|r| r.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if role_low == "libc" || path_low.contains("libc.so") {
                    has_glibc = true;
                }
                if role_low == "loader" || role_low == "ld" || is_loader_filename(&bin.path) {
                    has_glibc = true;
                    if bundled_loader_path.is_none() {
                        bundled_loader_path = Some(bin.path.clone());
                    }
                }
                if !is_support && primary_target_path.is_none() {
                    primary_target_path = Some(bin.path.clone());
                }

                let arch_low = bin.arch.to_ascii_lowercase();
                if arch_low.contains("x86_64") || arch_low.contains("amd64") {
                    push_unique(&mut sub_archetypes, String::from("elf_x86_64"));
                } else if arch_low.contains("x86") || arch_low.contains("i386") {
                    push_unique(&mut sub_archetypes, String::from("elf_x86_32"));
                } else if !arch_low.is_empty() {
                    push_unique(&mut sub_archetypes, format!("elf_{arch_low}"));
                    if !is_support
                        && (arch_low.contains("aarch64")
                            || arch_low.contains("arm")
                            || arch_low.contains("mips")
                            || arch_low.contains("riscv")
                            || arch_low.contains("ppc"))
                    {
                        has_cross_arch = true;
                        push_unique(&mut sub_archetypes, String::from("cross_arch_emulation"));
                        push_unique(
                            &mut static_facts,
                            format!(
                                "Cross-architecture target binary (`{}`: {}): execute locally via user-mode QEMU (`qemu-aarch64`/`qemu-arm`/`qemu-mips` with `-g <port>`) and debug with `gdb-multiarch`.",
                                bin.path, bin.arch
                            ),
                        );
                    }
                }

                if !is_support
                    && (bin.rwx_segments
                        || bin.mitigations.as_ref().is_some_and(|m| m.nx == Some(false)))
                {
                    triage_has_rwx = true;
                }
                if !is_support && bin.statically_linked {
                    has_statically_linked = true;
                    push_unique(&mut sub_archetypes, String::from("statically_linked"));
                    push_unique(
                        &mut static_facts,
                        String::from(
                            "Statically linked binary detected: no PLT/GOT or external libc; look for in-binary `syscall`/`mprotect` gadgets, ret2syscall, or SROP.",
                        ),
                    );
                }
                if bin.seccomp_bpf_detected
                    || (!is_support
                        && (bin.imports.iter().chain(bin.static_calls.iter()).any(|imp| {
                            let il = imp.to_ascii_lowercase();
                            il.contains("seccomp") || il == "prctl"
                        })))
                {
                    triage_has_seccomp = true;
                }
                if !is_support
                    && bin.imports.iter().chain(bin.static_calls.iter()).any(|imp| {
                        matches!(
                            imp.as_str(),
                            "malloc" | "free" | "calloc" | "realloc" | "mallopt"
                        )
                    })
                {
                    triage_has_heap = true;
                }

                if let Some(m) = &bin.mitigations {
                    if !is_support {
                        if m.pie == Some(true) {
                            push_unique(&mut sub_archetypes, String::from("pie_enabled"));
                        } else if m.pie == Some(false) {
                            push_unique(&mut sub_archetypes, String::from("pie_disabled"));
                        }
                        if m.canary == Some(true) {
                            push_unique(&mut sub_archetypes, String::from("canary_enabled"));
                        }
                        match m.relro {
                            RelroLevel::Full => {
                                push_unique(&mut sub_archetypes, String::from("full_relro"));
                            }
                            RelroLevel::Partial | RelroLevel::None => {
                                push_unique(&mut sub_archetypes, String::from("writable_got"));
                                push_unique(
                                    &mut static_facts,
                                    String::from(
                                        "Partial/No RELRO on target binary: GOT entries remain writable if an arbitrary or relative write primitive exists.",
                                    ),
                                );
                            }
                            RelroLevel::Unknown => {}
                        }
                    }
                    if let Some(ref g) = m.glibc_hint
                        && !g.trim().is_empty()
                        && let Some(ver) = parse_glibc_version(g)
                    {
                        max_glibc_version = Some(match max_glibc_version {
                            Some(cur) if cur >= ver => cur,
                            _ => ver,
                        });
                    }
                }
                if let Some(ver) = parse_glibc_version(&bin.path) {
                    max_glibc_version = Some(match max_glibc_version {
                        Some(cur) if cur >= ver => cur,
                        _ => ver,
                    });
                }
            }
        }

        if let Some((maj, min)) = max_glibc_version
            && (maj > 2 || (maj == 2 && min >= 34))
        {
            push_unique(
                &mut static_facts,
                format!(
                    "Runtime note: glibc {maj}.{min} (>=2.34) omits legacy malloc/free hook symbols; verify control-flow and allocator behavior directly against the target libc."
                ),
            );
        }

        if has_glibc {
            push_unique(&mut sub_archetypes, String::from("glibc_bundled"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Bundled libc/loader detected: challenge/ artifacts are read-only (0644); copy binary, libc, and loader into scratch/ and chmod +x before invoking ./<loader> --library-path . ./<bin> (or patchelf in scratch/) so offsets match remote.",
                ),
            );
            if let (Some(loader), Some(target)) = (bundled_loader_path.as_deref(), primary_target_path.as_deref()) {
                let loader_base = loader.rsplit('/').next().unwrap_or(loader);
                let target_base = target.rsplit('/').next().unwrap_or(target);
                push_unique(
                    &mut static_facts,
                    format!(
                        "Bundled ld.so parity runner: copy `{target}`, bundled libc, and `{loader}` into `scratch/`, `chmod +x`, and execute `./{loader_base} --library-path . ./{target_base}`."
                    ),
                );
            }
        }
        let has_seccomp = triage_has_seccomp
            || lower.contains("seccomp")
            || lower.contains("prctl(")
            || lower.contains("bpf_stmt");
        let has_shellcode = input
            .literal_files
            .iter()
            .any(|f| f.to_ascii_lowercase().ends_with(".asm"))
            || lower.contains("nasm")
            || (lower.contains("shellcode") && (lower.contains("rwx") || lower.contains("mmap")));
        let has_heap = triage_has_heap
            || lower.contains("malloc")
            || lower.contains("free(")
            || lower.contains("calloc");
        let has_format = lower.contains("printf(") || lower.contains("snprintf");
        let has_kernel = lower.contains("bzimage")
            || lower.contains("vmlinux")
            || lower.contains("qemu-system")
            || lower.contains("initramfs")
            || lower.contains("rootfs.cpio")
            || lower.contains("insmod")
            || (observed_files.iter().any(|f| f.ends_with(".ko")) && lower.contains("kernel"));

        if has_seccomp {
            push_unique(&mut sub_archetypes, String::from("seccomp_sandbox"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Seccomp/syscall filter detected: dump exact BPF rules with seccomp-tools dump before designing I/O sequence.",
                ),
            );
        }
        if triage_has_rwx {
            push_unique(&mut sub_archetypes, String::from("rwx_shellcode"));
            push_unique(
                &mut static_facts,
                String::from(
                    "RWX segment / NX-disabled binary detected: verify executable mapping/stack permissions and test direct shellcode execution locally first.",
                ),
            );
        }
        if has_shellcode {
            push_unique(&mut sub_archetypes, String::from("shellcode_constraint"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Assembly/shellcode constraint detected: verify exact byte allowlist, length cap, initial register state, and mmap/syscall behavior directly from `.asm`/disassembly before assembling with `nasm`/pwntools (`byte_constraint` + `local_command_witness`).",
                ),
            );
        }
        if has_heap {
            push_unique(&mut sub_archetypes, String::from("heap_lifecycle"));
        }
        if has_format {
            push_unique(&mut sub_archetypes, String::from("format_io"));
        }
        if has_kernel {
            push_unique(&mut sub_archetypes, String::from("kernel_qemu"));
        }
        if has_compose {
            push_unique(&mut sub_archetypes, String::from("container_env"));
        }
        if has_remote {
            push_unique(&mut sub_archetypes, String::from("remote_service"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("native_binary"));
        }

        push_unique(
            &mut complexity_checks,
            String::from("Verify architecture, stack alignment, and deterministic local reproduction before any remote interaction; avoid probabilistic address guessing."),
        );

        let recommended_tracks = vec![
            String::from("Track A (Static Disassembly & Layout Mapping): inspect ELF headers, mitigations, symbols, buffer sizes, struct layouts, and validation branches via readelf/objdump/nm."),
            String::from("Track B (Local Runtime Tracing & Harness Verification): confirm exact offsets, runtime state, and provided libc/environment alignment using bounded gdb/strace and deterministic Python harness."),
            String::from("Track C (Secondary State & Allocator Paths): inspect integer width conversions, signedness checks, format arguments, and object lifecycle invariants."),
            String::from("Track D (Environment Parity): verify solver runs cleanly against local binary/container without hardcoded addresses or sleeps."),
        ];

        let recon_checklist = vec![
            String::from("Report target architecture, bit-width, endianness, mitigations (NX/PIE/RELRO/Canary/Stripped), and bundled libc/loader."),
            String::from("Identify input read calls, exact stack/struct field offsets, integer bounds, and target verification/output path."),
            String::from("Verify whether deterministic local execution works on this host architecture within budget."),
        ];

        let (available_tools, missing_tools) = toolchain.partition_tools(PWN_BINS, PWN_PY);
        let planner_guidance = String::from(
            "Binary analysis planning priority: separate static layout/mitigation/control-flow mapping (Slot 1) from dynamic offset/environment verification (Slot 2). Confirm exact offsets from binary disassembly rather than guessing.",
        );

        let prefer_escalate = has_shellcode
            || triage_has_rwx
            || has_seccomp
            || has_heap
            || has_format
            || has_kernel
            || has_glibc
            || has_statically_linked
            || has_runtime_mismatch;

        let mut pre = CategoryPreAnalysis {
            category: String::from("pwn"),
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
                prefer_compose_canary: has_compose,
                recommended_timeout_secs: Some(600),
            },
            ..CategoryPreAnalysis::default()
        };
        if has_cross_arch {
            merge_toolchain_partition(
                &mut pre,
                toolchain,
                &["qemu-aarch64", "qemu-arm", "qemu-mips", "gdb-multiarch"],
                &[],
            );
        }
        pre
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = pwn_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.offset_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("offset_confirmed"), trimmed.chars().take(120).collect()));
            }
            if re.libc_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("libc_base_resolved"), trimmed.chars().take(120).collect()));
            }
            if re.canary_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("canary_observed"), trimmed.chars().take(120).collect()));
            }
            if re
                .stage_ok_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("stage_checkpoint_ok"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .seccomp_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((String::from("seccomp"), trimmed.chars().take(120).collect()));
            }
            if re
                .libc_leak_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((String::from("libc_leak"), trimmed.chars().take(120).collect()));
            }
            if re
                .heap_leak_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((String::from("heap_leak"), trimmed.chars().take(120).collect()));
            }
            if re
                .rip_control_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("rip_control"),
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

#[cfg(test)]
mod unit_tests {
    use ctf_core::error::CtfResult;
    use ctf_core::models::{
        BinaryFormat, BinaryTriage, Challenge, ChallengeId, ElfMitigations, TriageReport,
    };
    use tempfile::tempdir;

    use crate::strategy::toolchain::{PROBED_BINARIES, PROBED_PYTHON_MODULES};

    use super::*;

    #[test]
    fn glibc_234_runtime_note_and_neutral_tool_partition_are_clean() -> CtfResult<()> {
        let dir = tempdir()?;
        let probed_py: Vec<&str> = PROBED_PYTHON_MODULES.iter().map(|(_, lbl)| *lbl).collect();
        let full_tools = ToolchainInventory::from_sets(PROBED_BINARIES, &probed_py);
        let ch = Challenge {
            id: ChallengeId::from("pwn-clean-1"),
            name: String::from("CleanBin"),
            category: String::from("pwn"),
            canonical_category: String::from("pwn"),
            points: 200,
            description: String::from("Inspect ELF target"),
            ..Challenge::default()
        };
        let triage = TriageReport {
            binaries: vec![BinaryTriage {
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
                ..BinaryTriage::default()
            }],
            ..TriageReport::default()
        };

        let pre = PwnStrategy.pre_analyze(
            &PreAnalysisInput {
                challenge: &ch,
                triage: Some(&triage),
                challenge_dir: dir.path(),
                literal_files: &[],
                literal_urls: &[],
            },
            &full_tools,
        );

        assert!(pre.static_facts.iter().any(|f| {
            f == "Runtime note: glibc 2.39 (>=2.34) omits legacy malloc/free hook symbols; verify control-flow and allocator behavior directly against the target libc."
        }));
        for forbidden in ["__free_hook", "__malloc_hook", "FSOP", "_IO_wfile_jumps", "exit_funcs"] {
            assert!(
                !pre.static_facts.iter().any(|f| f.contains(forbidden)),
                "pwn static_facts must not contain `{forbidden}`: {:?}",
                pre.static_facts
            );
        }
        for omitted in [
            "ROPgadget",
            "ropper",
            "one_gadget",
            "seccomp-tools",
            "py:pwntools",
        ] {
            assert!(
                !pre.available_tools.iter().any(|t| t == omitted),
                "pwn available_tools must omit `{omitted}`"
            );
            assert!(
                !pre.missing_tools.iter().any(|t| t == omitted),
                "pwn missing_tools must omit `{omitted}`"
            );
        }
        assert!(pre.available_tools.iter().any(|t| t == "gdb"));
        assert!(pre.available_tools.iter().any(|t| t == "readelf"));
        assert!(pre.available_tools.iter().any(|t| t == "objdump"));
        assert!(pre.available_tools.iter().any(|t| t == "py:capstone"));
        Ok(())
    }
}
