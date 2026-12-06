use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CategoryTier {
    #[default]
    Domain,
    CatchAll,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum KeywordMatchMode {
    #[default]
    WholeToken,
    TokenPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeywordRule {
    pub term: String,
    pub match_mode: KeywordMatchMode,
    pub weight: u16,
}

impl KeywordRule {
    pub fn whole(term: impl Into<String>, weight: u16) -> Self {
        Self {
            term: term.into().to_lowercase(),
            match_mode: KeywordMatchMode::WholeToken,
            weight,
        }
    }

    pub fn prefix(term: impl Into<String>, weight: u16) -> Self {
        Self {
            term: term.into().to_lowercase(),
            match_mode: KeywordMatchMode::TokenPrefix,
            weight,
        }
    }
}

const CATCHALL_OVERRIDE_MIN_WEIGHT: u16 = 70;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CategoryDef {
    pub key: String,
    pub display_name: String,
    pub safe_label: String,
    pub title_suffix: String,
    pub tier: CategoryTier,
    pub keywords: Vec<KeywordRule>,
    #[serde(default)]
    pub exact_aliases: Vec<String>,
    pub instructions: Vec<String>,
    pub scope_focus: Option<String>,
    pub icon: String,
    pub color_token: String,
}

#[derive(Debug, Clone)]
pub struct CategoryNormalization<'a> {
    pub def: &'a CategoryDef,
    pub exact: bool,
    pub matched_tokens: usize,
    pub total_tokens: usize,
    pub has_unmatched_tokens: bool,
}

#[derive(Debug, Clone)]
pub struct CategoryRegistry {
    categories: BTreeMap<String, CategoryDef>,
    order: Vec<String>,
    fallback: CategoryDef,
}

impl Default for CategoryRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl CategoryRegistry {
    pub fn with_builtins() -> Self {
        let builtins = builtin_categories();
        let fallback = builtins
            .iter()
            .find(|c| c.key == "general")
            .cloned()
            .unwrap_or_else(default_general_category);
        let mut reg = Self {
            categories: BTreeMap::new(),
            order: Vec::new(),
            fallback,
        };
        for def in builtins {
            reg.register(def);
        }
        reg
    }

    pub fn register(&mut self, mut def: CategoryDef) {
        def.key = def.key.trim().to_lowercase();
        if def.key.is_empty() {
            return;
        }
        for rule in &mut def.keywords {
            rule.term = rule.term.trim().to_lowercase();
        }
        def.exact_aliases = def
            .exact_aliases
            .into_iter()
            .map(|alias| alias.trim().to_lowercase())
            .filter(|alias| !alias.is_empty())
            .collect();
        if def.key == "general" {
            self.fallback = def.clone();
        }
        if !self.categories.contains_key(&def.key) {
            self.order.push(def.key.clone());
        }
        self.categories.insert(def.key.clone(), def);
    }

    pub fn get(&self, key: &str) -> Option<&CategoryDef> {
        self.categories.get(&key.trim().to_lowercase())
    }

    pub fn all(&self) -> Vec<&CategoryDef> {
        self.order
            .iter()
            .filter_map(|k| self.categories.get(k))
            .collect()
    }

    pub fn normalize_key(&self, raw: &str) -> &str {
        self.normalize(raw).key.as_str()
    }

    pub fn normalize_detailed(&self, raw: &str) -> CategoryNormalization<'_> {
        let clean = raw.trim().to_lowercase();
        if clean.is_empty() {
            return CategoryNormalization {
                def: self.general(),
                exact: false,
                matched_tokens: 0,
                total_tokens: 0,
                has_unmatched_tokens: false,
            };
        }

        if let Some(exact_def) = self.match_exact_any(&clean) {
            let total = tokenize(&clean)
                .into_iter()
                .filter(|tok| !is_category_stopword(tok))
                .count();
            return CategoryNormalization {
                def: exact_def,
                exact: true,
                matched_tokens: total,
                total_tokens: total,
                has_unmatched_tokens: false,
            };
        }

        let def = self.normalize(raw);
        let all_tokens = tokenize(&clean);
        let mut matched = vec![false; all_tokens.len()];
        mark_def_matched_tokens(def, &all_tokens, &mut matched);

        let mut total_tokens = 0usize;
        let mut matched_tokens = 0usize;
        for (idx, tok) in all_tokens.iter().enumerate() {
            if is_category_stopword(tok) {
                continue;
            }
            total_tokens += 1;
            if matched.get(idx).copied().unwrap_or(false) {
                matched_tokens += 1;
            }
        }

        CategoryNormalization {
            def,
            exact: false,
            matched_tokens,
            total_tokens,
            has_unmatched_tokens: matched_tokens < total_tokens,
        }
    }

    pub fn normalize(&self, raw: &str) -> &CategoryDef {
        let clean = raw.trim().to_lowercase();
        if clean.is_empty() {
            return self.general();
        }

        if let Some(exact) = self.match_exact_any(&clean) {
            return exact;
        }

        let segments = split_segments(&clean);
        if let Some(primary) = segments.first()
            && let Some((_, found)) = self.match_segment_for_tier(primary, CategoryTier::Domain)
        {
            return found;
        }

        let primary_catchall = segments
            .first()
            .and_then(|primary| self.match_segment_for_tier(primary, CategoryTier::CatchAll));
        let min_domain_weight = if primary_catchall.is_some() {
            CATCHALL_OVERRIDE_MIN_WEIGHT
        } else {
            0
        };

        for secondary in segments.iter().skip(1) {
            if let Some((weight, found)) =
                self.match_segment_for_tier(secondary, CategoryTier::Domain)
                && weight >= min_domain_weight
            {
                return found;
            }
        }

        let all_tokens = tokenize(&clean);
        if let Some((weight, found)) = self.match_tokens_for_tier(&all_tokens, CategoryTier::Domain)
            && weight >= min_domain_weight
        {
            return found;
        }

        if let Some((_, found)) = primary_catchall {
            return found;
        }

        for seg in segments.iter().skip(1) {
            if let Some((_, found)) = self.match_segment_for_tier(seg, CategoryTier::CatchAll) {
                return found;
            }
        }

        if let Some((_, found)) = self.match_tokens_for_tier(&all_tokens, CategoryTier::CatchAll) {
            return found;
        }

        self.general()
    }

    fn general(&self) -> &CategoryDef {
        self.categories.get("general").unwrap_or(&self.fallback)
    }

    fn match_exact_any(&self, clean: &str) -> Option<&CategoryDef> {
        if let Some(cat) = self.categories.get(clean) {
            return Some(cat);
        }
        for key in &self.order {
            if let Some(cat) = self.categories.get(key)
                && (cat.display_name.to_lowercase() == clean
                    || cat.exact_aliases.iter().any(|alias| alias == clean))
            {
                return Some(cat);
            }
        }
        None
    }

    fn match_segment_for_tier(
        &self,
        segment: &str,
        tier: CategoryTier,
    ) -> Option<(u16, &CategoryDef)> {
        let seg = segment.trim();
        if seg.is_empty() {
            return None;
        }

        if let Some(cat) = self.categories.get(seg)
            && cat.tier == tier
        {
            return Some((u16::MAX, cat));
        }
        for key in &self.order {
            if let Some(cat) = self.categories.get(key)
                && cat.tier == tier
                && cat.display_name.to_lowercase() == seg
            {
                return Some((u16::MAX, cat));
            }
        }
        for key in &self.order {
            if let Some(cat) = self.categories.get(key)
                && cat.tier == tier
                && cat.exact_aliases.iter().any(|alias| alias == seg)
            {
                return Some((100, cat));
            }
        }

        let tokens = tokenize(seg);
        self.match_tokens_for_tier(&tokens, tier)
    }

    fn match_tokens_for_tier(
        &self,
        tokens: &[String],
        tier: CategoryTier,
    ) -> Option<(u16, &CategoryDef)> {
        if tokens.is_empty() {
            return None;
        }

        let mut best: Option<(MatchScore, &CategoryDef)> = None;

        for (order_idx, key) in self.order.iter().enumerate() {
            let Some(cat) = self.categories.get(key) else {
                continue;
            };
            if cat.tier != tier {
                continue;
            }
            for rule in &cat.keywords {
                if rule_matches_tokens(rule, tokens) {
                    let mode_bonus: u8 = match rule.match_mode {
                        KeywordMatchMode::WholeToken => 1,
                        KeywordMatchMode::TokenPrefix => 0,
                    };
                    let inv_order = usize::MAX.saturating_sub(order_idx);
                    let score = MatchScore {
                        weight: rule.weight,
                        mode_bonus,
                        term_len: rule.term.len(),
                        inv_order,
                    };
                    match best {
                        Some((best_score, _)) if score <= best_score => {}
                        _ => best = Some((score, cat)),
                    }
                }
            }
        }

        best.map(|(score, cat)| (score.weight, cat))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MatchScore {
    weight: u16,
    mode_bonus: u8,
    term_len: usize,
    inv_order: usize,
}

fn split_segments(input: &str) -> Vec<String> {
    let mut normalized = input.replace("::", "/");
    normalized = normalized.replace(" - ", "/");
    normalized = normalized.replace(" — ", "/");
    normalized = normalized.replace(" – ", "/");

    let mut out = Vec::new();
    for part in normalized.split(['/', '>', '|', ':']) {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn tokenize(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in segment.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn rule_matches_tokens(rule: &KeywordRule, tokens: &[String]) -> bool {
    if rule.term.is_empty() || tokens.is_empty() {
        return false;
    }

    let term_tokens = tokenize(&rule.term);
    if term_tokens.is_empty() || term_tokens.len() > tokens.len() {
        return false;
    }

    if term_tokens.len() == 1 {
        let Some(needle) = term_tokens.first() else {
            return false;
        };
        return match rule.match_mode {
            KeywordMatchMode::WholeToken => tokens.iter().any(|tok| tok == needle),
            KeywordMatchMode::TokenPrefix => tokens.iter().any(|tok| tok.starts_with(needle)),
        };
    }

    tokens.windows(term_tokens.len()).any(|window| {
        window
            .iter()
            .zip(term_tokens.iter())
            .enumerate()
            .all(|(idx, (tok, needle))| {
                if idx + 1 == term_tokens.len() && rule.match_mode == KeywordMatchMode::TokenPrefix
                {
                    tok.starts_with(needle)
                } else {
                    tok == needle
                }
            })
    })
}

fn mark_def_matched_tokens(def: &CategoryDef, tokens: &[String], matched: &mut [bool]) {
    for rule in &def.keywords {
        if rule.term.is_empty() {
            continue;
        }
        let term_tokens = tokenize(&rule.term);
        mark_token_sequence(&term_tokens, rule.match_mode, tokens, matched);
    }

    let key_tokens = tokenize(&def.key);
    mark_token_sequence(&key_tokens, KeywordMatchMode::WholeToken, tokens, matched);

    let display_tokens = tokenize(&def.display_name);
    mark_token_sequence(
        &display_tokens,
        KeywordMatchMode::WholeToken,
        tokens,
        matched,
    );

    for alias in &def.exact_aliases {
        let alias_tokens = tokenize(alias);
        mark_token_sequence(&alias_tokens, KeywordMatchMode::WholeToken, tokens, matched);
    }
}

fn mark_token_sequence(
    term_tokens: &[String],
    mode: KeywordMatchMode,
    tokens: &[String],
    matched: &mut [bool],
) {
    let term_len = term_tokens.len();
    if term_len == 0 || term_len > tokens.len() {
        return;
    }
    let last_start = tokens.len().saturating_sub(term_len);
    for start in 0..=last_start {
        let Some(window) = tokens.get(start..start + term_len) else {
            continue;
        };
        let is_match = window
            .iter()
            .zip(term_tokens.iter())
            .enumerate()
            .all(|(idx, (tok, needle))| {
                if idx + 1 == term_len && mode == KeywordMatchMode::TokenPrefix {
                    tok.starts_with(needle)
                } else {
                    tok == needle
                }
            });
        if is_match && let Some(flags) = matched.get_mut(start..start + term_len) {
            for flag in flags {
                *flag = true;
            }
        }
    }
}

fn is_category_stopword(tok: &str) -> bool {
    if tok.is_empty() || tok.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    matches!(
        tok,
        "easy"
            | "medium"
            | "hard"
            | "insane"
            | "baby"
            | "warmup"
            | "intro"
            | "challenge"
            | "chall"
            | "ctf"
            | "task"
            | "part"
            | "pt"
    )
}

fn default_general_category() -> CategoryDef {
    CategoryDef {
        key: String::from("general"),
        display_name: String::from("General"),
        safe_label: String::from("Challenge Analysis"),
        title_suffix: String::from("Challenge Analysis"),
        tier: CategoryTier::CatchAll,
        keywords: vec![
            KeywordRule::whole("general", 100),
            KeywordRule::whole("welcome", 80),
            KeywordRule::whole("sanity", 80),
            KeywordRule::whole("checkin", 80),
            KeywordRule::whole("check in", 80),
            KeywordRule::whole("intro", 75),
            KeywordRule::whole("warmup", 75),
            KeywordRule::whole("warm up", 75),
            KeywordRule::whole("baby", 60),
            KeywordRule::whole("beginner", 65),
            KeywordRule::whole("tutorial", 70),
        ],
        exact_aliases: Vec::new(),
        instructions: vec![
            String::from(
                "Inspect metadata, challenge README, triage report, and all attachments.",
            ),
            String::from("Build diagnostic test harnesses or analysis scripts in solver/."),
            String::from("Document hypotheses and findings in writeup/README.md."),
            String::from("Save any verified flag to flag.txt."),
        ],
        scope_focus: None,
        icon: String::from("🎯"),
        color_token: String::from("misc"),
    }
}

fn builtin_categories() -> Vec<CategoryDef> {
    vec![
        CategoryDef {
            key: String::from("web"),
            display_name: String::from("Web"),
            safe_label: String::from("Web Systems"),
            title_suffix: String::from("Web Architecture & Protocol Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::whole("web", 100),
                KeywordRule::whole("webapp", 95),
                KeywordRule::whole("websec", 95),
                KeywordRule::whole("xss", 75),
                KeywordRule::whole("sqli", 75),
                KeywordRule::whole("ssrf", 75),
                KeywordRule::whole("csrf", 75),
                KeywordRule::whole("ssti", 75),
                KeywordRule::whole("graphql", 75),
                KeywordRule::whole("jwt", 65),
                KeywordRule::whole("oauth", 65),
                KeywordRule::whole("http", 60),
                KeywordRule::whole("https", 60),
                KeywordRule::whole("injection", 60),
                KeywordRule::whole("frontend", 60),
                KeywordRule::whole("backend", 55),
                KeywordRule::whole("api", 55),
                KeywordRule::whole("dom", 55),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Review backend routes, template sinks, query parameters, and deserialization paths.",
                ),
                String::from(
                    "Inspect session and auth boundaries: cookies, JWT signatures, and role claims.",
                ),
                String::from(
                    "Check upload extensions, path traversal, and server-side request boundaries.",
                ),
            ],
            scope_focus: Some(String::from(
                "Focus strictly on defensive software architecture analysis and state modeling:",
            )),
            icon: String::from("🌐"),
            color_token: String::from("web"),
        },
        CategoryDef {
            key: String::from("crypto"),
            display_name: String::from("Crypto"),
            safe_label: String::from("Cryptographic Modeling"),
            title_suffix: String::from("Cryptographic Modeling & Reduction"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::prefix("crypto", 100),
                KeywordRule::whole("cryptanalysis", 95),
                KeywordRule::whole("rsa", 80),
                KeywordRule::whole("ecc", 80),
                KeywordRule::whole("ecdsa", 80),
                KeywordRule::whole("lattice", 80),
                KeywordRule::whole("lwe", 80),
                KeywordRule::whole("dlp", 80),
                KeywordRule::whole("lfsr", 80),
                KeywordRule::whole("zkp", 80),
                KeywordRule::whole("zk", 75),
                KeywordRule::whole("cipher", 75),
                KeywordRule::whole("aes", 75),
                KeywordRule::whole("prng", 75),
                KeywordRule::whole("des", 65),
                KeywordRule::whole("hash", 55),
                KeywordRule::whole("modular", 55),
                KeywordRule::whole("math", 50),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Extract public parameters: modulus, exponents, curves, IVs, and ciphertexts.",
                ),
                String::from(
                    "Check structural relations: small e, Wiener/Boneh-Durfee, factorable modulus, biased nonces, or linear recurrences.",
                ),
                String::from(
                    "Analyze cipher modes for keystream reuse, padding oracles, or ECB permutations.",
                ),
            ],
            scope_focus: None,
            icon: String::from("🔒"),
            color_token: String::from("crypto"),
        },
        CategoryDef {
            key: String::from("pwn"),
            display_name: String::from("Pwnable"),
            safe_label: String::from("Binary Analysis"),
            title_suffix: String::from("Binary Triage & Architecture Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::prefix("pwn", 100),
                KeywordRule::whole("binexp", 95),
                KeywordRule::whole("binex", 95),
                KeywordRule::whole("memory corruption", 90),
                KeywordRule::whole("binary", 80),
                KeywordRule::whole("bof", 80),
                KeywordRule::whole("shellcode", 80),
                KeywordRule::whole("kernel", 75),
                KeywordRule::whole("heap", 75),
                KeywordRule::whole("rop", 75),
                KeywordRule::whole("glibc", 75),
                KeywordRule::whole("format string", 75),
                KeywordRule::whole("exploitation", 70),
                KeywordRule::whole("exploit", 65),
                KeywordRule::whole("buffer", 55),
                KeywordRule::whole("overflow", 55),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Inspect binary protections: NX, PIE, Canary, RELRO, and target libc version.",
                ),
                String::from(
                    "Locate memory offsets: stack layout, format string offsets, or heap chunk geometry.",
                ),
                String::from(
                    "Validate exploit harness locally against the provided environment before running remotely.",
                ),
            ],
            scope_focus: Some(String::from(
                "Focus strictly on defensive software analysis and binary inspection:",
            )),
            icon: String::from("⚔️"),
            color_token: String::from("pwn"),
        },
        CategoryDef {
            key: String::from("reverse"),
            display_name: String::from("Reverse"),
            safe_label: String::from("Algorithm Recovery"),
            title_suffix: String::from("Algorithm Recovery & Behavior Modeling"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::whole("rev", 100),
                KeywordRule::prefix("revers", 100),
                KeywordRule::whole("crackme", 90),
                KeywordRule::whole("re", 85),
                KeywordRule::whole("decompile", 75),
                KeywordRule::whole("disasm", 75),
                KeywordRule::whole("malware", 75),
                KeywordRule::whole("obfuscation", 70),
                KeywordRule::whole("crack", 65),
                KeywordRule::whole("android", 65),
                KeywordRule::whole("apk", 65),
                KeywordRule::whole("ios", 65),
                KeywordRule::whole("mobile", 65),
                KeywordRule::whole("vm", 60),
                KeywordRule::whole("wasm", 60),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Map entrypoint, control dispatcher, string transformations, and verification checks.",
                ),
                String::from(
                    "Deconstruct custom VM opcodes, S-boxes, or modular transforms and invert constraints.",
                ),
                String::from("Verify recovered input deterministically against the local binary."),
            ],
            scope_focus: None,
            icon: String::from("⚙️"),
            color_token: String::from("rev"),
        },
        CategoryDef {
            key: String::from("forensics"),
            display_name: String::from("Forensics"),
            safe_label: String::from("Data Analysis"),
            title_suffix: String::from("Forensic Artifact & Data Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::prefix("forensic", 100),
                KeywordRule::prefix("foren", 95),
                KeywordRule::whole("dfir", 95),
                KeywordRule::whole("steganography", 95),
                KeywordRule::whole("steg", 90),
                KeywordRule::prefix("stego", 90),
                KeywordRule::whole("volatility", 85),
                KeywordRule::whole("pcap", 80),
                KeywordRule::whole("wireshark", 80),
                KeywordRule::whole("carving", 75),
                KeywordRule::whole("networking", 70),
                KeywordRule::whole("memory", 55),
                KeywordRule::whole("disk", 55),
                KeywordRule::whole("network", 50),
                KeywordRule::whole("image", 45),
                KeywordRule::whole("logs", 45),
                KeywordRule::whole("log", 40),
            ],
            exact_aliases: vec![String::from("for")],
            instructions: vec![
                String::from(
                    "Examine file headers, metadata, file systems, memory dumps, or network captures.",
                ),
                String::from(
                    "Extract embedded artifacts and reconstruct event timelines deterministically.",
                ),
            ],
            scope_focus: None,
            icon: String::from("🔍"),
            color_token: String::from("forensics"),
        },
        CategoryDef {
            key: String::from("blockchain"),
            display_name: String::from("Blockchain"),
            safe_label: String::from("Contract Verification"),
            title_suffix: String::from("Smart Contract & Blockchain Security Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::prefix("blockchain", 100),
                KeywordRule::whole("web3", 100),
                KeywordRule::whole("web 3", 100),
                KeywordRule::whole("solidity", 90),
                KeywordRule::whole("smart contract", 90),
                KeywordRule::whole("evm", 85),
                KeywordRule::whole("ethereum", 85),
                KeywordRule::whole("defi", 85),
                KeywordRule::whole("vyper", 85),
                KeywordRule::whole("solana", 85),
                KeywordRule::whole("ether", 70),
                KeywordRule::whole("contract", 55),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Audit contract ABI, source code, state variables, and access-control modifiers.",
                ),
                String::from(
                    "Verify arithmetic invariants, reentrancy guards, and token accounting flows.",
                ),
            ],
            scope_focus: None,
            icon: String::from("⛓️"),
            color_token: String::from("accent"),
        },
        CategoryDef {
            key: String::from("hardware"),
            display_name: String::from("Hardware"),
            safe_label: String::from("Signal Analysis"),
            title_suffix: String::from("Hardware & Signal Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::prefix("hardware", 100),
                KeywordRule::whole("hw", 90),
                KeywordRule::whole("rf", 85),
                KeywordRule::whole("sdr", 85),
                KeywordRule::whole("iot", 85),
                KeywordRule::whole("fpga", 85),
                KeywordRule::whole("verilog", 85),
                KeywordRule::whole("uart", 85),
                KeywordRule::whole("jtag", 85),
                KeywordRule::whole("saleae", 85),
                KeywordRule::whole("logic analyzer", 85),
                KeywordRule::whole("firmware", 80),
                KeywordRule::whole("embedded", 80),
                KeywordRule::whole("spi", 80),
                KeywordRule::whole("i2c", 80),
                KeywordRule::whole("radio", 75),
                KeywordRule::whole("dsp", 75),
                KeywordRule::whole("signal", 65),
                KeywordRule::whole("circuit", 60),
                KeywordRule::whole("logic", 40),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Determine signal properties: sample rate, modulation scheme, baud rate, or bus protocol.",
                ),
                String::from(
                    "Build a phased demodulation or bus-decoding script and verify checkpoints.",
                ),
            ],
            scope_focus: None,
            icon: String::from("📡"),
            color_token: String::from("accent"),
        },
        CategoryDef {
            key: String::from("ai"),
            display_name: String::from("AI / ML"),
            safe_label: String::from("Model Verification"),
            title_suffix: String::from("Machine Learning & Model Safety Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::whole("ai", 100),
                KeywordRule::whole("ml", 95),
                KeywordRule::whole("llm", 95),
                KeywordRule::whole("machine learning", 95),
                KeywordRule::whole("deep learning", 95),
                KeywordRule::whole("neural", 80),
                KeywordRule::whole("jailbreak", 75),
                KeywordRule::whole("adversarial", 75),
                KeywordRule::whole("gpt", 75),
                KeywordRule::whole("transformer", 70),
                KeywordRule::whole("prompt", 65),
                KeywordRule::whole("model", 45),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Inspect model architecture, weights, tokenizer configuration, and prompt templates.",
                ),
                String::from(
                    "Analyze decision boundaries and build offline inference probes in solver/.",
                ),
            ],
            scope_focus: None,
            icon: String::from("🧠"),
            color_token: String::from("accent"),
        },
        CategoryDef {
            key: String::from("osint"),
            display_name: String::from("OSINT"),
            safe_label: String::from("Intelligence Analysis"),
            title_suffix: String::from("Open Source Intelligence & Verification"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::whole("osint", 100),
                KeywordRule::whole("geoint", 95),
                KeywordRule::whole("imint", 95),
                KeywordRule::whole("humint", 95),
                KeywordRule::whole("geolocation", 85),
                KeywordRule::whole("reconnaissance", 80),
                KeywordRule::whole("recon", 75),
                KeywordRule::whole("geo", 70),
                KeywordRule::whole("social", 45),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from(
                    "Examine publicly available metadata, EXIF fields, and geospatial markers.",
                ),
                String::from(
                    "Cross-reference public archives, DNS registries, and certificate transparency logs.",
                ),
            ],
            scope_focus: None,
            icon: String::from("🕵️"),
            color_token: String::from("accent"),
        },
        CategoryDef {
            key: String::from("misc"),
            display_name: String::from("Misc"),
            safe_label: String::from("Miscellaneous Analysis"),
            title_suffix: String::from("Miscellaneous & Scripting Analysis"),
            tier: CategoryTier::CatchAll,
            keywords: vec![
                KeywordRule::prefix("misc", 100),
                KeywordRule::whole("pyjail", 80),
                KeywordRule::whole("ppc", 75),
                KeywordRule::whole("programming", 70),
                KeywordRule::whole("jail", 70),
                KeywordRule::whole("trivia", 70),
                KeywordRule::whole("coding", 65),
                KeywordRule::whole("algo", 65),
                KeywordRule::whole("algorithm", 60),
                KeywordRule::whole("bash", 60),
                KeywordRule::whole("sandbox", 60),
                KeywordRule::whole("golf", 60),
                KeywordRule::whole("other", 60),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![
                String::from("Inspect challenge description, encodings, scripts, and constraints."),
                String::from("Prototype deterministic solvers and record findings."),
            ],
            scope_focus: None,
            icon: String::from("🎲"),
            color_token: String::from("misc"),
        },
        default_general_category(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_hijack_normalization_suite() {
        let reg = CategoryRegistry::with_builtins();

        assert_eq!(reg.normalize("Web / Business Logic").key, "web");
        assert_eq!(reg.normalize("Web / Together").key, "web");
        assert_eq!(reg.normalize("Pwn / Baby").key, "pwn");
        assert_eq!(reg.normalize("Web / Image Upload").key, "web");
        assert_eq!(reg.normalize("Rev / Buffer").key, "reverse");
        assert_eq!(reg.normalize("Misc / AI").key, "ai");

        assert_eq!(reg.normalize("Together").key, "general");
        assert_eq!(reg.normalize("Baby Pwn").key, "pwn");
        assert_eq!(reg.normalize("Web3 / Solidity").key, "blockchain");
        assert_eq!(reg.normalize("AI / ML").key, "ai");
        assert_eq!(reg.normalize("Misc / Jail").key, "misc");
        assert_eq!(reg.normalize("Sanity Check").key, "general");
        assert_eq!(reg.normalize("Hardware / Logic Analyzer").key, "hardware");
        assert_eq!(reg.normalize("").key, "general");
        assert_eq!(reg.normalize("   ").key, "general");
        assert_eq!(reg.normalize("Completely Unknown Topic").key, "general");

        assert_eq!(reg.normalize("Reversing").key, "reverse");
        assert_eq!(reg.normalize("Reverse Engineering").key, "reverse");
        assert_eq!(reg.normalize("for").key, "forensics");
        assert_eq!(reg.normalize("FOR / PCAP").key, "forensics");
        assert_eq!(reg.normalize("Welcome for Everyone").key, "general");
        assert_eq!(reg.normalize("Tools for Web").key, "web");
        assert_eq!(reg.normalize("Steg").key, "forensics");
        assert_eq!(reg.normalize("Foren").key, "forensics");
        assert_eq!(reg.normalize("Networking").key, "forensics");
        assert_eq!(reg.normalize("Web 3").key, "blockchain");
        assert_eq!(reg.normalize("Memory Corruption").key, "pwn");
        assert_eq!(reg.normalize("Binex").key, "pwn");
        assert_eq!(reg.normalize("Cryptanalysis").key, "crypto");
        assert_eq!(reg.normalize("Misc / Business Logic").key, "misc");
        assert_eq!(reg.normalize("General / Business Logic").key, "general");
        assert_eq!(reg.normalize("Misc / Model").key, "misc");
    }

    #[test]
    fn builtin_count_and_custom_registration() {
        let mut reg = CategoryRegistry::with_builtins();
        assert_eq!(reg.all().len(), 11);

        reg.register(CategoryDef {
            key: String::from("quantum"),
            display_name: String::from("Quantum"),
            safe_label: String::from("Quantum Modeling"),
            title_suffix: String::from("Quantum Circuit Analysis"),
            tier: CategoryTier::Domain,
            keywords: vec![
                KeywordRule::whole("quantum", 100),
                KeywordRule::whole("qiskit", 90),
            ],
            exact_aliases: Vec::new(),
            instructions: vec![],
            scope_focus: None,
            icon: String::from("⚛️"),
            color_token: String::from("accent"),
        });

        assert_eq!(reg.normalize("Misc / Qiskit").key, "quantum");
        assert_eq!(reg.all().len(), 12);
    }

    #[test]
    fn normalize_detailed_flags_unmatched_subdomain_tokens() {
        let reg = CategoryRegistry::with_builtins();

        for (raw, expected_key) in [
            ("telemetry-dsp", "hardware"),
            ("quantum-crypto", "crypto"),
            ("cloud-web", "web"),
            ("game-rev", "reverse"),
            ("bio-signal", "hardware"),
        ] {
            let norm = reg.normalize_detailed(raw);
            assert_eq!(norm.def.key, expected_key);
            assert!(!norm.exact);
            assert_eq!(norm.matched_tokens, 1);
            assert_eq!(norm.total_tokens, 2);
            assert!(norm.has_unmatched_tokens);
        }

        let web_exact = reg.normalize_detailed("Web");
        assert_eq!(web_exact.def.key, "web");
        assert!(web_exact.exact);
        assert!(!web_exact.has_unmatched_tokens);

        let pwn_exact = reg.normalize_detailed("pwn");
        assert_eq!(pwn_exact.def.key, "pwn");
        assert!(pwn_exact.exact);
        assert!(!pwn_exact.has_unmatched_tokens);

        for (raw, expected_key) in [
            ("web-easy", "web"),
            ("crypto 2025", "crypto"),
            ("pwn-part-2", "pwn"),
            ("FOR / PCAP", "forensics"),
            ("Web 3", "blockchain"),
        ] {
            let norm = reg.normalize_detailed(raw);
            assert_eq!(norm.def.key, expected_key);
            assert!(!norm.has_unmatched_tokens);
            assert_eq!(norm.matched_tokens, norm.total_tokens);
        }

        let unknown = reg.normalize_detailed("Completely Unknown Topic");
        assert_eq!(unknown.def.key, "general");
        assert_eq!(unknown.matched_tokens, 0);
        assert_eq!(unknown.total_tokens, 3);
        assert!(unknown.has_unmatched_tokens);

        let empty = reg.normalize_detailed("   ");
        assert_eq!(empty.def.key, "general");
        assert!(!empty.has_unmatched_tokens);
        assert_eq!(empty.total_tokens, 0);
    }
}
