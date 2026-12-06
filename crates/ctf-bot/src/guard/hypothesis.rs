use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use ctf_solver::DisprovedKind;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const SPRT_UPPER_REPLAN: i64 = 2_900;
pub const SPRT_WARN_THRESHOLD: i64 = 970;
pub const SPRT_LOWER_FLOOR: i64 = -2_250;
pub const SPRT_LLR_MAX: i64 = 3_900;

const HIGH_CONFIDENCE_LOSAN_SIGNALS: &[&str] = &[
    "local_poc_ok",
    "controlled_rip",
    "libc_base_resolved",
    "constraint_inverted",
    "auth_state_verified",
    "local_sim_solved",
    "carved_magic",
    "stage_verified",
    "forward_parity_verified",
    "parser_diff_verified",
    "codec_roundtrip_verified",
    "carve_map_verified",
    "offset_confirmed",
    "canary_observed",
];

struct FactDedupRegexes {
    iso_ts: Option<Regex>,
    hex_lit: Option<Regex>,
    long_hex: Option<Regex>,
    long_num: Option<Regex>,
}

fn fact_dedup_regexes() -> &'static FactDedupRegexes {
    static RE: OnceLock<FactDedupRegexes> = OnceLock::new();
    RE.get_or_init(|| FactDedupRegexes {
        iso_ts: Regex::new(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
        )
        .ok(),
        hex_lit: Regex::new(r"(?i)\b0x[0-9a-f]+\b").ok(),
        long_hex: Regex::new(r"(?i)\b[0-9a-f]{16,}\b").ok(),
        long_num: Regex::new(r"\b\d{5,}\b").ok(),
    })
}

fn skeletonize_fact_for_dedup(raw: &str) -> String {
    let rx = fact_dedup_regexes();
    let s1 = match &rx.iso_ts {
        Some(re) => re.replace_all(raw, "<ts>").into_owned(),
        None => raw.to_owned(),
    };
    let s2 = match &rx.hex_lit {
        Some(re) => re.replace_all(&s1, "<hex>").into_owned(),
        None => s1,
    };
    let s3 = match &rx.long_hex {
        Some(re) => re.replace_all(&s2, "<hash>").into_owned(),
        None => s2,
    };
    let s4 = match &rx.long_num {
        Some(re) => re.replace_all(&s3, "<num>").into_owned(),
        None => s3,
    };
    s4.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn parse_losan_kind(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .split_once(':')
        .or_else(|| trimmed.split_once('='))
        .map_or(trimmed, |(k, _)| k)
        .trim()
}

fn is_high_confidence_losan(raw: &str) -> bool {
    let kind_low = parse_losan_kind(raw).to_ascii_lowercase();
    if HIGH_CONFIDENCE_LOSAN_SIGNALS.contains(&kind_low.as_str()) {
        return true;
    }
    let full_low = raw.to_ascii_lowercase();
    HIGH_CONFIDENCE_LOSAN_SIGNALS
        .iter()
        .any(|sig| full_low.contains(sig))
}

const DIRECTION_STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "from",
    "that",
    "this",
    "using",
    "via",
    "try",
    "trying",
    "attempt",
    "approach",
    "method",
    "strategy",
    "into",
    "onto",
    "over",
    "check",
    "test",
    "run",
    "running",
    "file",
    "code",
    "script",
    "python",
    "python3",
    "use",
    "only",
    "just",
    "make",
    "build",
    "write",
    "read",
    "find",
    "get",
    "set",
    "solve",
    "solver",
    "verify",
    "verifying",
    "verified",
    "verifier",
    "verification",
    "verific",
    "feedback",
    "rejected",
    "rejection",
    "failed",
    "failure",
    "candidate",
];

const SHORT_DOMAIN_TOKENS: &[&str] = &[
    "c", "d", "e", "n", "p", "q", "r", "s", "iv", "id", "ip", "db", "vm", "nx", "as", "io", "fs",
];

fn split_camel_and_non_alnum(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut current = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        let split_before = if let Some(prev) = current.chars().last() {
            let lower_to_upper = prev.is_ascii_lowercase() && ch.is_ascii_uppercase();
            let acronym_to_word = prev.is_ascii_uppercase()
                && ch.is_ascii_uppercase()
                && chars
                    .get(idx.saturating_add(1))
                    .is_some_and(char::is_ascii_lowercase);
            lower_to_upper || acronym_to_word
        } else {
            false
        };
        if split_before && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn stem_token(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    for suffix in ["ation", "tion", "ing", "ed", "es", "ly"] {
        if let Some(stem) = lower.strip_suffix(suffix)
            && stem.len() >= 3
        {
            return stem.to_owned();
        }
    }
    if lower.len() > 4 && lower.ends_with('s') && !lower.ends_with("ss") {
        return lower
            .strip_suffix('s')
            .unwrap_or(lower.as_str())
            .to_owned();
    }
    lower
}

fn looks_like_verifier_feedback_label(raw: &str) -> bool {
    let low = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    if let Some(rest) = low.strip_prefix("attempt ") {
        let mut parts = rest.split_whitespace();
        let first_is_num = parts
            .next()
            .is_some_and(|tok| {
                let cleaned = tok.trim_end_matches([':', '#', ',', '.']);
                !cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_digit())
            });
        if first_is_num
            && (low.contains("solver verification")
                || low.contains("verification")
                || low.contains("verifier"))
        {
            return true;
        }
    }
    low.starts_with("solver verification")
        || low.starts_with("verifier rejected")
        || low.starts_with("verifier_rejected")
        || low.starts_with("verifier error")
        || low.starts_with("verifier_error")
        || low.starts_with("verification failed")
}

fn ordered_direction_tokens(raw: &str) -> Vec<String> {
    if looks_like_verifier_feedback_label(raw) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for piece in split_camel_and_non_alnum(raw) {
        if piece.is_empty() {
            continue;
        }
        if DIRECTION_STOPWORDS.contains(&piece.as_str()) {
            continue;
        }
        if piece.len() < 3 && !SHORT_DOMAIN_TOKENS.contains(&piece.as_str()) {
            continue;
        }
        let stemmed = stem_token(&piece);
        if !DIRECTION_STOPWORDS.contains(&stemmed.as_str()) {
            out.push(stemmed);
        }
    }
    out
}

pub fn is_generic_verifier_feedback(raw: &str) -> bool {
    looks_like_verifier_feedback_label(raw) || ordered_direction_tokens(raw).is_empty()
}

pub fn normalize_direction_tokens(raw: &str) -> BTreeSet<String> {
    ordered_direction_tokens(raw).into_iter().collect()
}

fn char_trigram_dice(a: &str, b: &str) -> usize {
    let compact_a: Vec<u8> = a
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let compact_b: Vec<u8> = b
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact_a.is_empty() || compact_b.is_empty() {
        return 0;
    }
    if compact_a == compact_b {
        return 100;
    }
    if compact_a.len() < 3 || compact_b.len() < 3 {
        return 0;
    }
    let set_a: BTreeSet<[u8; 3]> = compact_a
        .windows(3)
        .filter_map(|w| <[u8; 3]>::try_from(w).ok())
        .collect();
    let set_b: BTreeSet<[u8; 3]> = compact_b
        .windows(3)
        .filter_map(|w| <[u8; 3]>::try_from(w).ok())
        .collect();
    let denom = set_a.len().saturating_add(set_b.len());
    if denom == 0 {
        return 0;
    }
    let inter = set_a.intersection(&set_b).count();
    inter.saturating_mul(200) / denom
}

pub fn matches_closed_hypothesis(proposal: &str, disproved: &str) -> bool {
    if is_generic_verifier_feedback(proposal) || is_generic_verifier_feedback(disproved) {
        return false;
    }
    let prop_ordered = ordered_direction_tokens(proposal);
    let disp_ordered = ordered_direction_tokens(disproved);
    let prop_tokens: BTreeSet<String> = prop_ordered.iter().cloned().collect();
    let disp_tokens: BTreeSet<String> = disp_ordered.iter().cloned().collect();
    if prop_tokens.is_empty() || disp_tokens.is_empty() {
        return false;
    }
    let overlap = prop_tokens.intersection(&disp_tokens).count();
    let min_len = prop_tokens.len().min(disp_tokens.len());
    let compact_prop = prop_ordered.concat();
    let compact_disp = disp_ordered.concat();
    let trigram_dice = char_trigram_dice(&compact_prop, &compact_disp);

    if min_len == 1 {
        return prop_tokens == disp_tokens || trigram_dice >= 85;
    }

    let cover_pct = overlap.saturating_mul(100) / min_len;
    let total_len = prop_tokens.len().saturating_add(disp_tokens.len());
    let dice_pct = overlap
        .saturating_mul(200)
        .checked_div(total_len)
        .unwrap_or(0);
    if overlap >= 2 && cover_pct >= 75 && dice_pct >= 55 {
        return true;
    }
    min_len >= 2 && trigram_dice >= 75
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ClosedHypothesisDecision {
    Allowed,
    Reopened {
        matched_hypothesis: String,
        reopen_reason: String,
    },
    RejectedDuplicate {
        matched_hypothesis: String,
        prior_reason: String,
    },
}

fn is_substantive_reopen_text(raw: &str, proposal: &str, prior_reason: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.chars().count() < 8 {
        return false;
    }
    let norm = trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let norm_prop = proposal
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let norm_prior = prior_reason
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if norm == norm_prop || norm == norm_prior {
        return false;
    }
    let token_count = split_camel_and_non_alnum(trimmed)
        .into_iter()
        .filter(|t| t.len() >= 2)
        .count();
    let has_anchor = trimmed.chars().any(|c| c.is_ascii_digit()) || norm.contains("0x");
    token_count >= 2 || has_anchor
}

pub trait DisprovedEntryRef {
    fn hypothesis(&self) -> &str;
    fn reason(&self) -> &str;
    fn kind(&self) -> DisprovedKind;
}

impl DisprovedEntryRef for (String, String) {
    fn hypothesis(&self) -> &str {
        self.0.as_str()
    }

    fn reason(&self) -> &str {
        self.1.as_str()
    }

    fn kind(&self) -> DisprovedKind {
        DisprovedKind::DisprovedConditional
    }
}

impl DisprovedEntryRef for (String, String, DisprovedKind) {
    fn hypothesis(&self) -> &str {
        self.0.as_str()
    }

    fn reason(&self) -> &str {
        self.1.as_str()
    }

    fn kind(&self) -> DisprovedKind {
        self.2
    }
}

impl DisprovedEntryRef for (&str, &str) {
    fn hypothesis(&self) -> &str {
        self.0
    }

    fn reason(&self) -> &str {
        self.1
    }

    fn kind(&self) -> DisprovedKind {
        DisprovedKind::DisprovedConditional
    }
}

impl DisprovedEntryRef for (&str, &str, DisprovedKind) {
    fn hypothesis(&self) -> &str {
        self.0
    }

    fn reason(&self) -> &str {
        self.1
    }

    fn kind(&self) -> DisprovedKind {
        self.2
    }
}

pub fn check_closed_hypothesis_proposal<E: DisprovedEntryRef>(
    proposal: &str,
    disproved: &[E],
    new_evidence: Option<&str>,
    reopen_reason: Option<&str>,
) -> ClosedHypothesisDecision {
    if is_generic_verifier_feedback(proposal) {
        return ClosedHypothesisDecision::Allowed;
    }
    for entry in disproved {
        if matches!(entry.kind(), DisprovedKind::TriedMiss) {
            continue;
        }
        let hyp = entry.hypothesis();
        if is_generic_verifier_feedback(hyp) {
            continue;
        }
        let prior_reason = entry.reason();
        if matches_closed_hypothesis(proposal, hyp) {
            let evidence_ok = new_evidence
                .is_some_and(|ev| is_substantive_reopen_text(ev, proposal, prior_reason));
            let reason_clean = reopen_reason
                .map(str::trim)
                .filter(|r| is_substantive_reopen_text(r, proposal, prior_reason))
                .map(str::to_owned);
            if evidence_ok
                && let Some(reason) = reason_clean
            {
                return ClosedHypothesisDecision::Reopened {
                    matched_hypothesis: hyp.to_owned(),
                    reopen_reason: reason,
                };
            }
            return ClosedHypothesisDecision::RejectedDuplicate {
                matched_hypothesis: hyp.to_owned(),
                prior_reason: prior_reason.to_owned(),
            };
        }
    }
    ClosedHypothesisDecision::Allowed
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TurnProgressInput {
    pub verified_facts: Vec<String>,
    pub inspected_files: Vec<String>,
    pub solver_digest: Option<String>,
    pub verifier_stages_passed: usize,
    pub verifier_fail_sig: Option<String>,
    pub turn_tokens: u64,
    pub in_loop: bool,
    pub veto_disproved: bool,
    #[serde(default)]
    pub verified_stage_witnesses: Vec<String>,
    #[serde(default)]
    pub stage_plan_created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TurnProgressExtras {
    pub losan_signals: Vec<String>,
    pub new_artifacts: Vec<String>,
    pub successful_local_exec_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ProgressVerdict {
    Advancing,
    StallWarning {
        stall_count: u32,
        tokens_since_progress: u64,
    },
    OuterReplanRequired {
        stall_count: u32,
        tokens_since_progress: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DualLedgerTracker {
    known_fact_digests: HashSet<String>,
    known_witness_digests: HashSet<String>,
    known_losan_digests: HashSet<String>,
    known_artifact_paths: HashSet<String>,
    known_local_exec_hashes: HashSet<String>,
    inspected_files_seen: HashSet<String>,
    last_solver_digest: Option<String>,
    best_verifier_stages_passed: usize,
    stall_count: u32,
    tokens_since_progress: u64,
    last_verifier_fail_sig: Option<String>,
    stall_token_cap: u64,
    progress_score: u32,
    sprt_llr_milli: i64,
}

impl DualLedgerTracker {
    pub fn new(stall_token_cap: u64) -> Self {
        Self {
            stall_token_cap,
            ..Self::default()
        }
    }

    pub fn compute_file_blake3(path: &Path) -> Option<String> {
        let bytes = std::fs::read(path).ok()?;
        Some(blake3::hash(&bytes).to_hex().to_string())
    }

    pub fn stall_count(&self) -> u32 {
        self.stall_count
    }

    pub fn tokens_since_progress(&self) -> u64 {
        self.tokens_since_progress
    }

    pub fn progress_score(&self) -> u32 {
        self.progress_score
    }

    pub fn best_verifier_stages_passed(&self) -> usize {
        self.best_verifier_stages_passed
    }

    pub fn sprt_llr_milli(&self) -> i64 {
        self.sprt_llr_milli
    }

    pub fn on_outer_replan(&mut self) {
        self.stall_count = 0;
        self.tokens_since_progress = 0;
        self.last_verifier_fail_sig = None;
        self.sprt_llr_milli = 0;
    }

    pub fn record_turn(&mut self, input: &TurnProgressInput) -> (ProgressVerdict, Vec<String>) {
        self.record_turn_extended(input, &TurnProgressExtras::default())
    }

    pub fn record_turn_extended(
        &mut self,
        input: &TurnProgressInput,
        extra: &TurnProgressExtras,
    ) -> (ProgressVerdict, Vec<String>) {
        let mut deltas: Vec<String> = Vec::new();
        let mut new_witnesses: usize = 0;
        let mut new_losan_count: usize = 0;
        let mut new_high_conf_losan: usize = 0;
        let mut new_artifact_count: usize = 0;
        let mut new_local_exec_count: usize = 0;

        for witness in &input.verified_stage_witnesses {
            let trimmed = witness.trim();
            if !trimmed.is_empty() && self.known_witness_digests.insert(trimmed.to_owned()) {
                new_witnesses = new_witnesses.saturating_add(1);
                deltas.push(format!(
                    "stage_witness:{}",
                    trimmed.chars().take(48).collect::<String>()
                ));
            }
        }

        for signal in &extra.losan_signals {
            let trimmed = signal.trim();
            if trimmed.is_empty() {
                continue;
            }
            let skel = skeletonize_fact_for_dedup(trimmed);
            if skel.is_empty() {
                continue;
            }
            let digest = blake3::hash(skel.as_bytes()).to_hex().to_string();
            if self.known_losan_digests.insert(digest) {
                new_losan_count = new_losan_count.saturating_add(1);
                if is_high_confidence_losan(trimmed) {
                    new_high_conf_losan = new_high_conf_losan.saturating_add(1);
                    deltas.push(format!(
                        "losan_breakthrough:{}",
                        trimmed.chars().take(60).collect::<String>()
                    ));
                } else {
                    deltas.push(format!(
                        "losan:{}",
                        trimmed.chars().take(60).collect::<String>()
                    ));
                }
            }
        }

        if input.stage_plan_created {
            deltas.push(String::from("stage_plan_created"));
        }

        for fact in &input.verified_facts {
            let norm = skeletonize_fact_for_dedup(fact);
            if norm.len() < 4 {
                continue;
            }
            let digest = blake3::hash(norm.as_bytes()).to_hex().to_string();
            if self.known_fact_digests.insert(digest) {
                deltas.push(format!("fact:{}", fact.chars().take(60).collect::<String>()));
            }
        }

        for path in &input.inspected_files {
            let trimmed = path.trim();
            if !trimmed.is_empty() && self.inspected_files_seen.insert(trimmed.to_owned()) {
                deltas.push(format!("file:{trimmed}"));
            }
        }

        for artifact in &extra.new_artifacts {
            let trimmed = artifact.trim();
            if !trimmed.is_empty() && self.known_artifact_paths.insert(trimmed.to_owned()) {
                new_artifact_count = new_artifact_count.saturating_add(1);
                deltas.push(format!("artifact:{trimmed}"));
            }
        }

        for exec_hash in &extra.successful_local_exec_hashes {
            let trimmed = exec_hash.trim();
            if !trimmed.is_empty() && self.known_local_exec_hashes.insert(trimmed.to_owned()) {
                new_local_exec_count = new_local_exec_count.saturating_add(1);
                deltas.push(format!(
                    "local_exec:{}",
                    trimmed.chars().take(32).collect::<String>()
                ));
            }
        }

        let mut solver_updated = false;
        if let Some(ref digest) = input.solver_digest
            && !digest.is_empty()
            && self.last_solver_digest.as_deref() != Some(digest.as_str())
        {
            self.last_solver_digest = Some(digest.clone());
            solver_updated = true;
            deltas.push(String::from("solver_updated"));
        }

        let prev_best_stages = self.best_verifier_stages_passed;
        let stage_gain = input
            .verifier_stages_passed
            .saturating_sub(prev_best_stages);
        if stage_gain > 0 {
            self.best_verifier_stages_passed = input.verifier_stages_passed;
            deltas.push(format!("verifier_stages:{}", input.verifier_stages_passed));
        }

        let same_verify_err_raw = input.verifier_fail_sig.is_some()
            && input.verifier_fail_sig == self.last_verifier_fail_sig;
        if let Some(ref sig) = input.verifier_fail_sig {
            self.last_verifier_fail_sig = Some(sig.clone());
        } else if input.verifier_stages_passed > 0 {
            self.last_verifier_fail_sig = None;
        }
        let same_verify_err_blocks =
            same_verify_err_raw && !solver_updated && new_witnesses == 0 && new_losan_count == 0;

        let tau_tok: i64 = if self.stall_token_cap == 0 {
            0
        } else {
            let raw = u128::from(input.turn_tokens).saturating_mul(2_900u128)
                / u128::from(self.stall_token_cap);
            i64::try_from(raw.min(5_800u128)).unwrap_or(5_800)
        };

        if new_witnesses > 0 || new_high_conf_losan > 0 {
            let witness_bonus = u32::try_from(new_witnesses)
                .unwrap_or(u32::MAX)
                .saturating_mul(60);
            let losan_bonus = u32::try_from(new_high_conf_losan.min(3))
                .unwrap_or(3)
                .saturating_mul(40);
            let stage_bonus = u32::try_from(stage_gain)
                .unwrap_or(u32::MAX)
                .saturating_mul(15);
            let bonus = witness_bonus
                .saturating_add(losan_bonus)
                .saturating_add(stage_bonus);
            self.progress_score = self.progress_score.saturating_add(bonus);
            self.sprt_llr_milli = SPRT_LOWER_FLOOR;
            self.stall_count = 0;
            self.tokens_since_progress = 0;
            self.last_verifier_fail_sig = None;
            return (ProgressVerdict::Advancing, deltas);
        }

        if !deltas.is_empty() && !same_verify_err_blocks && !input.in_loop && !input.veto_disproved
        {
            let new_exec_or_artifact = new_artifact_count.saturating_add(new_local_exec_count);
            let other_deltas = deltas.len().saturating_sub(new_exec_or_artifact);
            let exec_artifact_bonus = u32::try_from(new_exec_or_artifact.min(2))
                .unwrap_or(2)
                .saturating_mul(12);
            let other_bonus = u32::try_from(other_deltas.min(5))
                .unwrap_or(5)
                .saturating_mul(10);
            let stage_bonus = u32::try_from(stage_gain)
                .unwrap_or(u32::MAX)
                .saturating_mul(15);
            let gained = other_bonus
                .saturating_add(exec_artifact_bonus)
                .saturating_add(stage_bonus);
            self.progress_score = self.progress_score.saturating_add(gained);

            let k_milli: i64 = i64::from(gained)
                .saturating_mul(45)
                .saturating_add(
                    i64::try_from(new_artifact_count.min(6))
                        .unwrap_or(6)
                        .saturating_mul(200),
                )
                .saturating_add(
                    i64::try_from(new_local_exec_count.min(12))
                        .unwrap_or(12)
                        .saturating_mul(80),
                )
                .saturating_add(if solver_updated { 400 } else { 0 })
                .saturating_add(
                    i64::try_from(stage_gain.min(4))
                        .unwrap_or(4)
                        .saturating_mul(500),
                )
                .min(5_500);
            let evidence_milli: i64 = k_milli.saturating_mul(1_100) / 1_000;
            self.sprt_llr_milli = self
                .sprt_llr_milli
                .saturating_add(tau_tok)
                .saturating_sub(evidence_milli)
                .clamp(SPRT_LOWER_FLOOR, SPRT_LLR_MAX);

            if self.sprt_llr_milli >= SPRT_UPPER_REPLAN {
                self.tokens_since_progress = self
                    .tokens_since_progress
                    .saturating_add(input.turn_tokens);
                return (
                    ProgressVerdict::OuterReplanRequired {
                        stall_count: self.stall_count,
                        tokens_since_progress: self.tokens_since_progress,
                        reason: format!(
                            "wald sprt drift threshold reached (llr={} >= {}, tokens_since_progress={})",
                            self.sprt_llr_milli, SPRT_UPPER_REPLAN, self.tokens_since_progress
                        ),
                    },
                    deltas,
                );
            }
            if self.sprt_llr_milli >= SPRT_WARN_THRESHOLD {
                self.tokens_since_progress = self
                    .tokens_since_progress
                    .saturating_add(input.turn_tokens);
                return (
                    ProgressVerdict::StallWarning {
                        stall_count: self.stall_count,
                        tokens_since_progress: self.tokens_since_progress,
                    },
                    deltas,
                );
            }

            self.stall_count = self.stall_count.saturating_sub(1);
            self.tokens_since_progress = 0;
            return (ProgressVerdict::Advancing, deltas);
        }

        if input.in_loop || input.veto_disproved {
            self.stall_count = self.stall_count.saturating_add(2);
        } else {
            self.stall_count = self.stall_count.saturating_add(1);
        }
        self.tokens_since_progress = self
            .tokens_since_progress
            .saturating_add(input.turn_tokens);

        let raw_delta = tau_tok
            .max(SPRT_WARN_THRESHOLD)
            .saturating_add(if input.in_loop || input.veto_disproved {
                SPRT_WARN_THRESHOLD
            } else {
                0
            });
        let delta = if self.sprt_llr_milli < 0 && input.in_loop && !input.veto_disproved {
            raw_delta.min(SPRT_UPPER_REPLAN.saturating_add(SPRT_WARN_THRESHOLD))
        } else {
            raw_delta
        };
        self.sprt_llr_milli = self
            .sprt_llr_milli
            .saturating_add(delta)
            .clamp(SPRT_LOWER_FLOOR, SPRT_LLR_MAX);

        if self.stall_count >= 3 || self.sprt_llr_milli >= SPRT_UPPER_REPLAN {
            let reason = if self.sprt_llr_milli >= SPRT_UPPER_REPLAN {
                format!(
                    "wald sprt replan threshold reached (llr={} >= {}, stall_count={}, tokens_since_progress={})",
                    self.sprt_llr_milli,
                    SPRT_UPPER_REPLAN,
                    self.stall_count,
                    self.tokens_since_progress
                )
            } else {
                format!(
                    "dual-ledger stall counter reached {} (same_verify_err={}, in_loop={}, veto_disproved={})",
                    self.stall_count, same_verify_err_blocks, input.in_loop, input.veto_disproved
                )
            };
            (
                ProgressVerdict::OuterReplanRequired {
                    stall_count: self.stall_count,
                    tokens_since_progress: self.tokens_since_progress,
                    reason,
                },
                deltas,
            )
        } else {
            (
                ProgressVerdict::StallWarning {
                    stall_count: self.stall_count,
                    tokens_since_progress: self.tokens_since_progress,
                },
                deltas,
            )
        }
    }
}
