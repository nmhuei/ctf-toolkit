mod blockchain;
mod crypto;
mod extended;
mod forensics;
mod open_world;
mod pwn;
mod reverse;
mod toolchain;
mod web;

#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use ctf_core::category::CategoryRegistry;
use ctf_core::models::{Challenge, TriageReport};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::guard::LoopGuardConfig;
use crate::models::{DEFAULT_ESCALATION_LADDER, resolve_model_alias};

pub use blockchain::BlockchainStrategy;
pub use crypto::CryptoStrategy;
pub use extended::{AiMlStrategy, GeneralStrategy, HardwareStrategy, OsintStrategy};
pub use forensics::ForensicsStrategy;
pub use open_world::{
    ArchivePeekSummary, ArchiveTextEntry, peek_archive_summary, peek_archive_text_entries,
};
pub use pwn::PwnStrategy;
pub use reverse::ReverseStrategy;
pub use toolchain::ToolchainInventory;
pub use web::WebStrategy;

const FORBIDDEN_PRE_ANALYSIS_FILES: &[&str] = &[
    "flag.txt",
    "worker-report.json",
    "submit_history.json",
    "workspace.db",
    "workspace.db-wal",
    "workspace.db-shm",
    "cookie.txt",
    "cookies.txt",
    "cookies.json",
    "secrets.vault",
    "vault.key",
    "bridge.token",
    ".env",
];

const MAX_CONTEXT_MARKDOWN_CHARS: usize = 2_400;
const MAX_PLANNER_GUIDANCE_CHARS: usize = 1_000;

const STATIC_ANALYSIS_BLOCKED_NEEDLES: &[&str] = &[
    "ropgadget",
    "one_gadget",
    "ropper",
    "pwntools",
    "sqlmap",
    "patchelf",
    "seccomp-tools",
    "nasm",
    "flatter",
    "fpylll",
    "parisizemax",
    "gp -s",
    "sage script.py",
    "volatility",
    "sleuth kit",
    "tesseract",
    "pycryptodome",
    "not installed locally",
    "ctf_stage_verify",
    "ctf_escalate_verify",
    "local_command_witness",
    "solve.py",
    "chmod +x",
    "--library-path",
    "target_url",
    "scratch/",
    "fsop",
    "_io_wfile_jumps",
    "__free_hook",
    "__malloc_hook",
    "exit_funcs",
    "mangled exit",
    "bypass gadget",
    "dom xss",
    "dom_xss",
    "mxss",
    "shellcode",
    "rop chain",
    "+ rop",
    "exploit",
    "payload",
    "hijack",
    "backdoor",
    "ret2",
    "padding oracle",
    "reentrancy",
];

const STATIC_ANALYSIS_BLOCKED_WORDS: &[&str] = &["xss", "sqli", "ssrf", "ssti", "rce"];

pub(super) fn contains_ascii_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = idx
            .checked_sub(1)
            .and_then(|i| bytes.get(i))
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        let after_ok = bytes
            .get(idx.saturating_add(needle.len()))
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

pub(super) fn contains_any_ascii_word(haystack: &str, needles: &[&str]) -> bool {
    needles
        .iter()
        .any(|needle| contains_ascii_word(haystack, needle))
}

fn normalize_static_archetype(raw: &str) -> &str {
    match raw {
        "rwx_shellcode" => "rwx_memory_segment",
        "shellcode_constraint" => "assembly_byte_constraint",
        "dom_xss_sanitizer" => "dom_sanitizer_sink",
        "reentrancy_cei" => "external_callback_cei",
        "dns_rebind_https_only" => "dns_tls_origin_policy",
        "ecrecover_sig_malleability" => "signature_verification_ecrecover",
        "llm_prompt_guardrail" => "model_input_policy",
        other => other,
    }
}

fn sanitize_static_label(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !is_static_analysis_safe_line(trimmed) {
        return None;
    }
    Some(trimmed)
}

pub(crate) fn is_static_analysis_safe_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("- installed local tools:")
        || lower.starts_with("installed local tools:")
        || lower.starts_with("- unavailable tools:")
        || lower.starts_with("unavailable tools:")
        || lower.starts_with("- stage verify:")
        || lower.starts_with("stage verify:")
    {
        return false;
    }
    !STATIC_ANALYSIS_BLOCKED_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
        && !contains_any_ascii_word(&lower, STATIC_ANALYSIS_BLOCKED_WORDS)
}

pub fn filter_static_analysis_markdown(raw: &str) -> String {
    let mut kept = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest_start) = lower
            .strip_prefix("- detected sub-archetypes:")
            .or_else(|| lower.strip_prefix("detected sub-archetypes:"))
            .map(|rem| trimmed.len().saturating_sub(rem.len()))
        {
            let tail = trimmed.get(rest_start..).unwrap_or("");
            let mut clean_arch: Vec<&str> = Vec::new();
            for part in tail.split(',') {
                let item = part.trim();
                if item.is_empty() {
                    continue;
                }
                let norm = normalize_static_archetype(item);
                if is_static_analysis_safe_line(norm) && !clean_arch.contains(&norm) {
                    clean_arch.push(norm);
                }
            }
            if !clean_arch.is_empty() {
                kept.push(format!("- Surface topology: {}", clean_arch.join(", ")));
            }
            continue;
        }
        if is_static_analysis_safe_line(line) {
            kept.push(line.to_owned());
        }
    }
    kept.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CategoryVerifierHints {
    pub allow_network_execution: bool,
    pub prefer_escalate_verify: bool,
    pub prefer_compose_canary: bool,
    pub recommended_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CategoryPolicy {
    pub loop_guard: LoopGuardConfig,
    pub stall_token_multiplier_pct: u32,
    pub escalation_ladder: Vec<String>,
    pub snapshot_max_bytes: usize,
}

impl Default for CategoryPolicy {
    fn default() -> Self {
        Self {
            loop_guard: LoopGuardConfig::default(),
            stall_token_multiplier_pct: 100,
            escalation_ladder: DEFAULT_ESCALATION_LADDER
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            snapshot_max_bytes: 48 * 1024,
        }
    }
}

impl CategoryPolicy {
    pub fn scaled_stall_token_cap(&self, base_cap: u64) -> u64 {
        let pct = u64::from(self.stall_token_multiplier_pct.clamp(50, 200));
        base_cap.saturating_mul(pct).saturating_div(100).max(1)
    }

    pub fn effective_escalation_ladder(&self, configured_ladder: &[String]) -> Vec<String> {
        let is_default_configured = configured_ladder.len() == DEFAULT_ESCALATION_LADDER.len()
            && configured_ladder
                .iter()
                .zip(DEFAULT_ESCALATION_LADDER.iter())
                .all(|(a, b)| resolve_model_alias(a) == resolve_model_alias(b));
        if is_default_configured && !self.escalation_ladder.is_empty() {
            self.escalation_ladder
                .iter()
                .map(|m| resolve_model_alias(m))
                .filter(|m| !m.trim().is_empty())
                .collect()
        } else {
            configured_ladder
                .iter()
                .map(|m| resolve_model_alias(m))
                .filter(|m| !m.trim().is_empty())
                .collect()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CategoryPreAnalysis {
    pub category: String,
    #[serde(default)]
    pub raw_category_label: String,
    #[serde(default)]
    pub open_world_mode: bool,
    pub sub_archetypes: Vec<String>,
    pub static_facts: Vec<String>,
    pub recommended_tracks: Vec<String>,
    pub complexity_checks: Vec<String>,
    pub recon_checklist: Vec<String>,
    pub available_tools: Vec<String>,
    pub missing_tools: Vec<String>,
    pub planner_guidance: String,
    pub verifier_hints: CategoryVerifierHints,
}

impl CategoryPreAnalysis {
    pub fn is_empty(&self) -> bool {
        !self.open_world_mode
            && self.sub_archetypes.is_empty()
            && self.static_facts.is_empty()
            && self.complexity_checks.is_empty()
            && self.available_tools.is_empty()
            && self.missing_tools.is_empty()
    }

    pub fn render_context_markdown(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut lines = Vec::new();
        lines.push(format!(
            "## Category Pre-Analysis ({})",
            if self.category.is_empty() {
                "general"
            } else {
                self.category.as_str()
            }
        ));
        if self.open_world_mode {
            let trimmed_label = self.raw_category_label.trim();
            if trimmed_label.is_empty() {
                lines.push(String::from(
                    "- Mode: open-world adaptive — prioritize observed artifacts, formats, protocols, and executable proofs over fixed category assumptions.",
                ));
            } else {
                lines.push(format!(
                    "- Mode: open-world adaptive (label `{trimmed_label}`) — prioritize observed artifacts, formats, protocols, and executable proofs over fixed category assumptions."
                ));
            }
        }
        if !self.sub_archetypes.is_empty() {
            lines.push(format!(
                "- Detected sub-archetypes: {}",
                self.sub_archetypes.join(", ")
            ));
        }
        if !self.available_tools.is_empty() {
            lines.push(format!(
                "- Installed local tools: {}",
                self.available_tools.join(", ")
            ));
        }
        if self.verifier_hints.prefer_escalate_verify {
            lines.push(String::from(
                "- Stage verify: 1-call `ctf_stage_verify(stage_id, candidate, task={kind, spec})` — kinds: `local_command_witness`, `forward_parity`, `byte_constraint`, `checksum_preimage`, `permutation_inverse`, `span_reassembly`, `modular_linear`, `xor_system`, `partial_factor`, `lattice_cvp_svp`, `bitvector_system`, `recurrence_trace`, `finite_state_trace`, `finite_field_system`.",
            ));
        }
        for check in self.complexity_checks.iter().take(4) {
            lines.push(format!("- Bound: {check}"));
        }
        for fact in self.static_facts.iter().take(10) {
            lines.push(format!("- Fact: {fact}"));
        }
        join_capped_lines(&lines, MAX_CONTEXT_MARKDOWN_CHARS)
    }

    pub fn render_static_analysis_context_markdown(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let filtered_facts: Vec<&str> = self
            .static_facts
            .iter()
            .map(String::as_str)
            .filter(|fact| is_static_analysis_safe_line(fact))
            .take(10)
            .collect();
        let filtered_checks: Vec<&str> = self
            .complexity_checks
            .iter()
            .map(String::as_str)
            .filter(|check| is_static_analysis_safe_line(check))
            .take(4)
            .collect();
        let mut lines = Vec::new();
        lines.push(format!(
            "## Category Pre-Analysis ({})",
            if self.category.is_empty() {
                "general"
            } else {
                self.category.as_str()
            }
        ));
        if self.open_world_mode {
            if let Some(trimmed_label) = sanitize_static_label(&self.raw_category_label) {
                lines.push(format!(
                    "- Mode: open-world adaptive (label `{trimmed_label}`) — ground static analysis in observed artifacts, file topology, formats, and protocols."
                ));
            } else {
                lines.push(String::from(
                    "- Mode: open-world adaptive — ground static analysis in observed artifacts, file topology, formats, and protocols.",
                ));
            }
        }
        if !self.sub_archetypes.is_empty() {
            let mut clean_arch: Vec<&str> = Vec::with_capacity(self.sub_archetypes.len());
            for raw in &self.sub_archetypes {
                let norm = normalize_static_archetype(raw.as_str());
                if is_static_analysis_safe_line(norm) && !clean_arch.contains(&norm) {
                    clean_arch.push(norm);
                }
            }
            if !clean_arch.is_empty() {
                lines.push(format!("- Surface topology: {}", clean_arch.join(", ")));
            }
        }
        for check in filtered_checks {
            lines.push(format!("- Bound: {check}"));
        }
        for fact in filtered_facts {
            lines.push(format!("- Fact: {fact}"));
        }
        if lines.len() == 1 {
            lines.push(String::from(
                "- Static surface: inspect listed workspace artifacts, file topology, formats, symbols, and configuration read-only.",
            ));
        }
        join_capped_lines(&lines, MAX_CONTEXT_MARKDOWN_CHARS)
    }

    pub fn render_planner_guidance(&self) -> String {
        let mut lines = Vec::new();
        if self.open_world_mode {
            if let Some(trimmed_label) = sanitize_static_label(&self.raw_category_label) {
                lines.push(format!(
                    "Open-world adaptive mode (raw label `{trimmed_label}`): trust observed artifact formats, protocols, and file structure over fixed category labels."
                ));
            } else {
                lines.push(String::from(
                    "Open-world adaptive mode: trust observed artifact formats, protocols, and file structure over fixed category labels.",
                ));
            }
        }
        let trimmed_guidance = self.planner_guidance.trim();
        if !trimmed_guidance.is_empty() && is_static_analysis_safe_line(trimmed_guidance) {
            lines.push(trimmed_guidance.to_owned());
        }
        if !self.sub_archetypes.is_empty() {
            let mut clean_arch: Vec<&str> = Vec::with_capacity(self.sub_archetypes.len());
            for raw in &self.sub_archetypes {
                let norm = normalize_static_archetype(raw.as_str());
                if is_static_analysis_safe_line(norm) && !clean_arch.contains(&norm) {
                    clean_arch.push(norm);
                }
            }
            if !clean_arch.is_empty() {
                lines.push(format!("Surface topology: {}", clean_arch.join(", ")));
            }
        }
        for check in self
            .complexity_checks
            .iter()
            .filter(|c| is_static_analysis_safe_line(c))
            .take(3)
        {
            lines.push(format!("Complexity check: {check}"));
        }
        for fact in self
            .static_facts
            .iter()
            .filter(|f| is_static_analysis_safe_line(f))
            .take(4)
        {
            lines.push(format!("Static fact: {fact}"));
        }
        join_capped_lines(&lines, MAX_PLANNER_GUIDANCE_CHARS)
    }
}

pub struct PreAnalysisInput<'a> {
    pub challenge: &'a Challenge,
    pub triage: Option<&'a TriageReport>,
    pub challenge_dir: &'a Path,
    pub literal_files: &'a [String],
    pub literal_urls: &'a [String],
}

pub trait CategoryStrategy: Send + Sync {
    fn category(&self) -> &'static str;

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy::default()
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis;

    fn extract_progress_signals(&self, _text: &str) -> Vec<(String, String)> {
        Vec::new()
    }
}

#[derive(Clone)]
pub struct CategoryStrategyRegistry {
    strategies: BTreeMap<&'static str, Arc<dyn CategoryStrategy>>,
    fallback: Arc<dyn CategoryStrategy>,
    category_registry: CategoryRegistry,
}

impl Default for CategoryStrategyRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl CategoryStrategyRegistry {
    pub fn builtin() -> Self {
        let fallback: Arc<dyn CategoryStrategy> = Arc::new(GeneralStrategy);
        let list: Vec<Arc<dyn CategoryStrategy>> = vec![
            Arc::new(CryptoStrategy),
            Arc::new(WebStrategy),
            Arc::new(PwnStrategy),
            Arc::new(ReverseStrategy),
            Arc::new(ForensicsStrategy),
            Arc::new(BlockchainStrategy),
            Arc::new(HardwareStrategy),
            Arc::new(AiMlStrategy),
            Arc::new(OsintStrategy),
            Arc::clone(&fallback),
        ];
        let mut strategies: BTreeMap<&'static str, Arc<dyn CategoryStrategy>> = BTreeMap::new();
        for strategy in list {
            strategies.insert(strategy.category(), strategy);
        }
        Self {
            strategies,
            fallback,
            category_registry: CategoryRegistry::with_builtins(),
        }
    }

    pub fn resolve(&self, raw_category: &str) -> &dyn CategoryStrategy {
        let trimmed = raw_category.trim().to_ascii_lowercase();
        if let Some(exact) = self.strategies.get(trimmed.as_str()) {
            return exact.as_ref();
        }
        let canonical = self.category_registry.normalize_key(raw_category);
        self.strategies
            .get(canonical)
            .map(Arc::as_ref)
            .unwrap_or(self.fallback.as_ref())
    }

    pub fn policy_for(&self, raw_category: &str) -> CategoryPolicy {
        self.resolve(raw_category).policy()
    }

    pub fn pre_analyze(
        &self,
        raw_category: &str,
        input: &PreAnalysisInput<'_>,
    ) -> CategoryPreAnalysis {
        let toolchain = ToolchainInventory::detect_cached();
        self.pre_analyze_with_toolchain(raw_category, input, toolchain)
    }

    pub fn pre_analyze_with_toolchain(
        &self,
        raw_category: &str,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let open_world_mode =
            !open_world::is_known_canonical_category(raw_category, &self.category_registry);
        let observed = Arc::new(observe_workspace(
            input.challenge_dir,
            input.literal_files,
            14,
            48 * 1024,
        ));
        let _guard = ScopedWorkspaceGuard::enter(Arc::clone(&observed));
        let mut pre = self.resolve(raw_category).pre_analyze(input, toolchain);
        pre.raw_category_label = raw_category.trim().to_owned();
        pre.open_world_mode = open_world_mode;
        enrich_secondary_domains(&mut pre, input, toolchain);
        open_world::enrich_open_world_and_cross_domains(
            &mut pre,
            raw_category,
            open_world_mode,
            input,
            &observed,
            toolchain,
        );
        pre
    }

    pub fn extract_signals(&self, raw_category: &str, text: &str) -> Vec<(String, String)> {
        self.resolve(raw_category).extract_progress_signals(text)
    }

    pub fn registered_categories(&self) -> Vec<&'static str> {
        self.strategies.keys().copied().collect()
    }
}

pub(super) fn merge_toolchain_partition(
    pre: &mut CategoryPreAnalysis,
    toolchain: &ToolchainInventory,
    bins: &[&str],
    py_mods: &[&str],
) {
    let (avail, missing) = toolchain.partition_tools(bins, py_mods);
    for tool in avail {
        push_unique(&mut pre.available_tools, tool);
    }
    for tool in missing {
        push_unique(&mut pre.missing_tools, tool);
    }
}

fn enrich_secondary_domains(
    pre: &mut CategoryPreAnalysis,
    input: &PreAnalysisInput<'_>,
    toolchain: &ToolchainInventory,
) {
    let Some(triage) = input.triage else {
        return;
    };

    if pre.category != "web"
        && let Some(web) = triage.web.as_ref()
        && (!web.frameworks.is_empty() || !web.routes.is_empty() || !web.endpoints.is_empty())
    {
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_web"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["curl", "sqlite3"],
            &["requests", "httpx", "beautifulsoup4", "pyjwt"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid web surface detected: inspect HTTP routes, cookies/tokens, and DB/template boundaries alongside primary domain logic; read TARGET_URL from env.",
            ),
        );
        if has_live_target_endpoint(input) {
            pre.verifier_hints.allow_network_execution = true;
        }
    }

    if pre.category != "crypto"
        && let Some(crypto) = triage.crypto.as_ref()
        && (!crypto.primitives.is_empty() || !crypto.sage_or_math_files.is_empty())
    {
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_crypto"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["sage", "flatter"],
            &["pycryptodome", "z3", "sympy", "gmpy2"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid crypto surface detected: verify exact primitive parameters, algebraic structure, and deterministic local oracle before remote replay.",
            ),
        );
        pre.verifier_hints.prefer_escalate_verify = true;
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid 2-stage DAG: Stage 1 isolate and verify the crypto/codec witness via ctf_stage_verify (`local_command_witness`, `checksum_preimage`, `xor_system`, `modular_linear`); Stage 2 wire the verified witness into standalone solve.py.",
            ),
        );
    }

    if !matches!(pre.category.as_str(), "pwn" | "reverse") && !triage.binaries.is_empty() {
        push_unique(
            &mut pre.sub_archetypes,
            String::from("hybrid_native_binary"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &["file", "readelf", "objdump", "gdb"],
            &["capstone"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid native binary surface detected: inspect headers, symbols, and validation logic via file/readelf/objdump before blind execution.",
            ),
        );
    }

    if pre.category != "blockchain" && triage.blockchain.is_some() {
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_blockchain"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["forge", "cast", "anvil", "solc", "curl"],
            &["web3", "eth_abi", "eth_account", "pycryptodome"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid blockchain surface detected: inspect smart-contract state variables, ABI selectors, storage layout, and win predicate offline before RPC replay.",
            ),
        );
        pre.verifier_hints.prefer_escalate_verify = true;
    }

    if pre.category != "ai" && !triage.ml.is_empty() {
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_ai_ml"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "file", "strings"],
            &["numpy", "scipy", "torch", "onnxruntime", "safetensors", "scikit-learn"],
        );
        if triage.ml.iter().any(|m| m.unsafe_pickle) {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Hybrid ML artifact with unsafe_pickle detected: do NOT unpickle directly; inspect opcodes statically via pickletools.dis() or load weights safely with weights_only=True.",
                ),
            );
        } else {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Hybrid AI/ML model surface detected: inspect tensor shapes, weights, and exact layer equations locally before optimization.",
                ),
            );
        }
    }

    if pre.category != "forensics" && !triage.forensics.is_empty() {
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_forensics"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["tshark", "binwalk", "exiftool", "vol", "sqlite3"],
            &["scapy", "python-evtx"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Hybrid forensics artifact detected: batch header, stream, and timeline extraction into a single output-bounded Python/tshark pass.",
            ),
        );
    }
}

const REFERENCE_URL_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    "wikipedia.org",
    "arxiv.org",
    "eprint.iacr.org",
    "doi.org",
    "docs.python.org",
    "developer.mozilla.org",
    "datatracker.ietf.org",
    "rfc-editor.org",
    "stackoverflow.com",
    "drive.google.com",
    "docs.google.com",
    "mega.nz",
    "dropbox.com",
    "mediafire.com",
    "pastebin.com",
    "youtube.com",
    "youtu.be",
    "discord.gg",
    "discord.com",
    "twitter.com",
    "x.com",
    "t.me",
    "ctftime.org",
    "crates.io",
    "pypi.org",
    "npmjs.com",
    "npmjs.org",
    "hub.docker.com",
    "cve.mitre.org",
    "nvd.nist.gov",
    "owasp.org",
    "portswigger.net",
    "cwe.mitre.org",
];

const ATTACHMENT_URL_PATH_MARKERS: &[&str] = &[
    "/files/",
    "/download/",
    "/downloads/",
    "/attachments/",
    "/releases/download/",
    "/blobs/",
    "/assets/",
];

const ATTACHMENT_URL_EXTS: &[&str] = &[
    ".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".rar", ".pdf", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".mp3", ".wav", ".mp4", ".pcap", ".pcapng", ".apk", ".ipa", ".jar", ".whl",
    ".bin", ".elf", ".exe", ".iso", ".img", ".dmg", ".deb", ".rpm", ".md", ".txt",
];

fn extract_url_host_and_path(raw: &str) -> (String, String) {
    let lower = raw.trim().to_ascii_lowercase();
    let after_scheme = lower
        .split_once("://")
        .map_or(lower.as_str(), |(_, rest)| rest);
    let (authority, path) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (
            after_scheme.get(..idx).unwrap_or(""),
            after_scheme.get(idx..).unwrap_or(""),
        ),
        None => (after_scheme, ""),
    };
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host_clean = host.trim_start_matches("www.");
    let path_clean = path.split(['?', '#']).next().unwrap_or(path);
    (host_clean.to_owned(), path_clean.to_owned())
}

fn is_reference_or_attachment_url(url: &str) -> bool {
    let (host, path) = extract_url_host_and_path(url);
    if host.is_empty() {
        return true;
    }
    if REFERENCE_URL_HOSTS
        .iter()
        .any(|denied| host == *denied || host.ends_with(&format!(".{denied}")))
    {
        return true;
    }
    if ATTACHMENT_URL_PATH_MARKERS
        .iter()
        .any(|marker| path.contains(marker))
    {
        return true;
    }
    ATTACHMENT_URL_EXTS.iter().any(|ext| path.ends_with(ext))
}

pub(super) fn has_live_target_endpoint(input: &PreAnalysisInput<'_>) -> bool {
    if input
        .challenge
        .connection_info
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    input.literal_urls.iter().any(|u| {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            return false;
        }
        let is_attachment_url = input
            .challenge
            .files
            .iter()
            .any(|att| att.url.trim() == trimmed);
        if is_attachment_url {
            return false;
        }
        !is_reference_or_attachment_url(trimmed)
    })
}

pub(super) fn push_unique(target: &mut Vec<String>, item: String) {
    let trimmed = item.trim();
    if trimmed.is_empty() {
        return;
    }
    if !target.iter().any(|existing| existing == trimmed) {
        target.push(trimmed.to_owned());
    }
}

pub(super) fn is_forbidden_rel_path(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    if norm.contains("..") {
        return true;
    }
    let trimmed = norm.trim_start_matches("./");
    let file_name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let low = file_name.to_ascii_lowercase();
    if low == "metadata.json" {
        return !trimmed.contains('/');
    }
    FORBIDDEN_PRE_ANALYSIS_FILES.contains(&low.as_str())
}

pub(super) struct ObservedWorkspace {
    pub text_files: Vec<(String, String)>,
    pub observed_files_lower: Vec<String>,
}

thread_local! {
    static SCOPED_OBSERVED_WORKSPACE: RefCell<Option<Arc<ObservedWorkspace>>> = const { RefCell::new(None) };
}

struct ScopedWorkspaceGuard {
    prev: Option<Arc<ObservedWorkspace>>,
}

impl ScopedWorkspaceGuard {
    fn enter(observed: Arc<ObservedWorkspace>) -> Self {
        let prev = SCOPED_OBSERVED_WORKSPACE.with(|cell| cell.borrow_mut().replace(observed));
        Self { prev }
    }
}

impl Drop for ScopedWorkspaceGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        SCOPED_OBSERVED_WORKSPACE.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("").to_owned()
}

pub(super) fn observe_workspace(
    challenge_dir: &Path,
    literal_files: &[String],
    max_files: usize,
    max_bytes_per_file: usize,
) -> ObservedWorkspace {
    let mut text_files = Vec::new();
    let mut observed_files_lower: Vec<String> = Vec::new();
    let mut seen_observed: BTreeSet<String> = BTreeSet::new();
    let mut archive_candidates: Vec<&str> = Vec::new();

    for rel in literal_files {
        let norm_low = rel.replace('\\', "/").to_ascii_lowercase();
        if seen_observed.insert(norm_low.clone()) {
            observed_files_lower.push(norm_low);
        }
        if is_forbidden_rel_path(rel) {
            continue;
        }
        if open_world::is_peekable_archive_path(rel) {
            archive_candidates.push(rel.as_str());
            continue;
        }
        if text_files.len() >= max_files {
            continue;
        }
        let full = challenge_dir.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(file) = File::open(&full) else {
            continue;
        };
        let mut buf = Vec::with_capacity(
            usize::try_from(meta.len())
                .unwrap_or(max_bytes_per_file)
                .min(max_bytes_per_file),
        );
        if file
            .take(u64::try_from(max_bytes_per_file).unwrap_or(48 * 1024))
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if buf.is_empty() || buf.contains(&0u8) {
            continue;
        }
        let text = match std::str::from_utf8(&buf) {
            Ok(s) => s.to_owned(),
            Err(err) if err.error_len().is_none() => buf
                .get(..err.valid_up_to())
                .and_then(|s| std::str::from_utf8(s).ok())
                .map(str::to_owned)
                .unwrap_or_default(),
            Err(_) => continue,
        };
        if !text.trim().is_empty() {
            text_files.push((rel.clone(), text));
        }
    }

    for rel in archive_candidates.into_iter().take(4) {
        let remaining_slots = max_files.saturating_sub(text_files.len());
        let full = challenge_dir.join(rel);
        let max_total = remaining_slots
            .saturating_mul(max_bytes_per_file.min(16 * 1024))
            .min(64 * 1024);
        let summary = open_world::peek_archive_summary(
            &full,
            remaining_slots,
            max_bytes_per_file,
            max_total,
        );
        for member in summary.all_member_paths {
            let member_low = member.replace('\\', "/").to_ascii_lowercase();
            if seen_observed.insert(member_low.clone()) {
                observed_files_lower.push(member_low);
            }
        }
        for entry in summary.text_entries {
            if text_files.len() >= max_files {
                break;
            }
            text_files.push((format!("{rel}!{}", entry.member_path), entry.content));
        }
    }

    ObservedWorkspace {
        text_files,
        observed_files_lower,
    }
}

pub(super) fn current_observed_files_lower(literal_files: &[String]) -> Vec<String> {
    if let Some(cached) = SCOPED_OBSERVED_WORKSPACE.with(|cell| cell.borrow().clone()) {
        return cached.observed_files_lower.clone();
    }
    literal_files
        .iter()
        .map(|f| f.replace('\\', "/").to_ascii_lowercase())
        .collect()
}

pub(super) fn read_bounded_text_files(
    challenge_dir: &Path,
    literal_files: &[String],
    max_files: usize,
    max_bytes_per_file: usize,
) -> Vec<(String, String)> {
    if let Some(cached) = SCOPED_OBSERVED_WORKSPACE.with(|cell| cell.borrow().clone()) {
        return cached
            .text_files
            .iter()
            .take(max_files)
            .map(|(k, v)| (k.clone(), truncate_utf8_bytes(v, max_bytes_per_file)))
            .filter(|(_, v)| !v.trim().is_empty())
            .collect();
    }
    observe_workspace(challenge_dir, literal_files, max_files, max_bytes_per_file).text_files
}

pub(super) fn build_search_corpus(
    input: &PreAnalysisInput<'_>,
    text_files: &[(String, String)],
) -> String {
    let mut corpus = String::new();
    corpus.push_str(&input.challenge.name);
    corpus.push('\n');
    corpus.push_str(&input.challenge.category);
    corpus.push('\n');
    corpus.push_str(&input.challenge.description);
    corpus.push('\n');
    if let Some(ref conn) = input.challenge.connection_info {
        corpus.push_str(conn);
        corpus.push('\n');
    }
    for hint in &input.challenge.hints {
        corpus.push_str(hint);
        corpus.push('\n');
    }
    for rel in input.literal_files {
        corpus.push_str(rel);
        corpus.push('\n');
    }
    for (rel, content) in text_files {
        corpus.push_str(rel);
        corpus.push('\n');
        corpus.push_str(content);
        corpus.push('\n');
    }
    corpus
}

fn join_capped_lines(lines: &[String], max_chars: usize) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = line
            .chars()
            .count()
            .saturating_add(usize::from(!out.is_empty()));
        if out.chars().count().saturating_add(extra) > max_chars {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}
