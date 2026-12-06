use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BINARY_CACHE_SCHEMA_VERSION: u32 = 1;
pub const MAX_CACHE_SYMBOLS: usize = 200;
pub const MAX_CACHE_GADGETS: usize = 100;
pub const MAX_CACHE_STRINGS: usize = 120;
pub const MAX_CACHE_NOTES: usize = 40;
pub const MAX_SECCOMP_RULES: usize = 64;

const MAX_CACHE_SOURCES: usize = 32;
const MAX_CACHE_PROTECTIONS: usize = 32;
const MAX_SHORT_CHARS: usize = 128;
const MAX_ITEM_CHARS: usize = 512;
const MAX_NOTE_CHARS: usize = 1024;

const fn default_binary_cache_schema_version() -> u32 {
    BINARY_CACHE_SCHEMA_VERSION
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clean_bounded(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || max_chars == 0 {
        return String::new();
    }
    trimmed.chars().take(max_chars).collect()
}

fn clean_opt(opt: &mut Option<String>, max_chars: usize) {
    if let Some(raw) = opt.take() {
        let cleaned = clean_bounded(&raw, max_chars);
        if !cleaned.is_empty() {
            *opt = Some(cleaned);
        }
    }
}

fn sanitize_string_list(items: &mut Vec<String>, max_items: usize, max_chars: usize) {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len().min(max_items));
    for raw in items.drain(..) {
        if out.len() >= max_items {
            break;
        }
        let cleaned = clean_bounded(&raw, max_chars);
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    *items = out;
}

fn merge_string_list(dst: &mut Vec<String>, incoming: &[String], max_items: usize) -> usize {
    let mut seen: BTreeSet<String> = dst.iter().cloned().collect();
    let mut added = 0usize;
    for item in incoming {
        if dst.len() >= max_items {
            break;
        }
        if !item.is_empty() && seen.insert(item.clone()) {
            dst.push(item.clone());
            added = added.saturating_add(1);
        }
    }
    added
}

pub fn validate_blake3_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn normalize_blake3_hex(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if validate_blake3_hex(trimmed) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinarySymbolEntry {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinaryGadgetEntry {
    pub address: String,
    pub instruction: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinaryAnalysisCacheEntry {
    #[serde(default = "default_binary_cache_schema_version")]
    pub schema_version: u32,
    pub blake3: String,
    #[serde(default)]
    pub binary_name: String,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub entry_point: Option<String>,
    #[serde(default)]
    pub protections: BTreeMap<String, String>,
    #[serde(default)]
    pub symbols: Vec<BinarySymbolEntry>,
    #[serde(default)]
    pub gadgets: Vec<BinaryGadgetEntry>,
    #[serde(default)]
    pub interesting_strings: Vec<String>,
    #[serde(default)]
    pub seccomp_rules: Vec<String>,
    #[serde(default)]
    pub libc_info: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinaryCacheMergeOutcome {
    pub created: bool,
    pub symbols_added: usize,
    pub gadgets_added: usize,
    pub strings_added: usize,
    pub seccomp_added: usize,
    pub notes_added: usize,
}

impl BinaryAnalysisCacheEntry {
    pub fn new(blake3: impl Into<String>, binary_name: impl Into<String>) -> Self {
        let raw_hash = blake3.into();
        let hash = normalize_blake3_hex(&raw_hash)
            .unwrap_or_else(|| raw_hash.trim().to_ascii_lowercase());
        let name = clean_bounded(&binary_name.into(), MAX_SHORT_CHARS);
        Self {
            schema_version: BINARY_CACHE_SCHEMA_VERSION,
            blake3: hash,
            binary_name: name,
            updated_at_unix: now_unix_secs(),
            ..Self::default()
        }
    }

    pub fn sanitize(&mut self) {
        if self.schema_version == 0 {
            self.schema_version = BINARY_CACHE_SCHEMA_VERSION;
        }
        self.blake3 = normalize_blake3_hex(&self.blake3)
            .unwrap_or_else(|| self.blake3.trim().to_ascii_lowercase());
        self.binary_name = clean_bounded(&self.binary_name, MAX_SHORT_CHARS);
        clean_opt(&mut self.arch, MAX_SHORT_CHARS);
        clean_opt(&mut self.format, MAX_SHORT_CHARS);
        clean_opt(&mut self.entry_point, MAX_SHORT_CHARS);
        clean_opt(&mut self.libc_info, MAX_ITEM_CHARS);

        let mut clean_prots = BTreeMap::new();
        for (raw_k, raw_v) in std::mem::take(&mut self.protections) {
            if clean_prots.len() >= MAX_CACHE_PROTECTIONS {
                break;
            }
            let k = clean_bounded(&raw_k, MAX_SHORT_CHARS);
            let v = clean_bounded(&raw_v, MAX_SHORT_CHARS);
            if !k.is_empty() && !v.is_empty() {
                clean_prots.insert(k, v);
            }
        }
        self.protections = clean_prots;

        let mut sym_index: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut clean_syms: Vec<BinarySymbolEntry> =
            Vec::with_capacity(self.symbols.len().min(MAX_CACHE_SYMBOLS));
        for sym in self.symbols.drain(..) {
            let name = clean_bounded(&sym.name, MAX_SHORT_CHARS);
            let address = clean_bounded(&sym.address, MAX_SHORT_CHARS);
            let kind = clean_bounded(&sym.kind, MAX_SHORT_CHARS);
            if name.is_empty() && address.is_empty() {
                continue;
            }
            let key = (name.clone(), address.clone());
            if let Some(&idx) = sym_index.get(&key) {
                if let Some(existing) = clean_syms.get_mut(idx)
                    && existing.kind.is_empty()
                    && !kind.is_empty()
                {
                    existing.kind = kind;
                }
                continue;
            }
            if clean_syms.len() >= MAX_CACHE_SYMBOLS {
                continue;
            }
            let idx = clean_syms.len();
            sym_index.insert(key, idx);
            clean_syms.push(BinarySymbolEntry {
                name,
                address,
                kind,
            });
        }
        self.symbols = clean_syms;

        let mut gadget_seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut clean_gadgets: Vec<BinaryGadgetEntry> =
            Vec::with_capacity(self.gadgets.len().min(MAX_CACHE_GADGETS));
        for g in self.gadgets.drain(..) {
            if clean_gadgets.len() >= MAX_CACHE_GADGETS {
                break;
            }
            let address = clean_bounded(&g.address, MAX_SHORT_CHARS);
            let instruction = clean_bounded(&g.instruction, MAX_ITEM_CHARS);
            if address.is_empty() && instruction.is_empty() {
                continue;
            }
            if gadget_seen.insert((address.clone(), instruction.clone())) {
                clean_gadgets.push(BinaryGadgetEntry {
                    address,
                    instruction,
                });
            }
        }
        self.gadgets = clean_gadgets;

        sanitize_string_list(
            &mut self.interesting_strings,
            MAX_CACHE_STRINGS,
            MAX_ITEM_CHARS,
        );
        sanitize_string_list(&mut self.seccomp_rules, MAX_SECCOMP_RULES, MAX_ITEM_CHARS);
        sanitize_string_list(&mut self.notes, MAX_CACHE_NOTES, MAX_NOTE_CHARS);
        sanitize_string_list(&mut self.sources, MAX_CACHE_SOURCES, MAX_SHORT_CHARS);
    }

    pub fn merge_from(&mut self, incoming: &Self) -> BinaryCacheMergeOutcome {
        self.sanitize();
        let mut inc = incoming.clone();
        inc.sanitize();

        if self.binary_name.is_empty() && !inc.binary_name.is_empty() {
            self.binary_name = inc.binary_name;
        }
        if self.arch.is_none() {
            self.arch = inc.arch;
        }
        if self.format.is_none() {
            self.format = inc.format;
        }
        if self.entry_point.is_none() {
            self.entry_point = inc.entry_point;
        }
        if self.libc_info.is_none() {
            self.libc_info = inc.libc_info;
        }

        for (k, v) in inc.protections {
            if let Some(existing) = self.protections.get_mut(&k) {
                if (existing.is_empty() || existing.eq_ignore_ascii_case("unknown"))
                    && !v.eq_ignore_ascii_case("unknown")
                {
                    *existing = v;
                }
            } else if self.protections.len() < MAX_CACHE_PROTECTIONS {
                self.protections.insert(k, v);
            }
        }

        let mut sym_index: BTreeMap<(String, String), usize> = self
            .symbols
            .iter()
            .enumerate()
            .map(|(idx, s)| ((s.name.clone(), s.address.clone()), idx))
            .collect();
        let mut symbols_added = 0usize;
        for sym in inc.symbols {
            let key = (sym.name.clone(), sym.address.clone());
            if let Some(&idx) = sym_index.get(&key) {
                if let Some(existing) = self.symbols.get_mut(idx)
                    && existing.kind.is_empty()
                    && !sym.kind.is_empty()
                {
                    existing.kind = sym.kind;
                }
                continue;
            }
            if self.symbols.len() >= MAX_CACHE_SYMBOLS {
                break;
            }
            let idx = self.symbols.len();
            sym_index.insert(key, idx);
            self.symbols.push(sym);
            symbols_added = symbols_added.saturating_add(1);
        }

        let mut gadget_seen: BTreeSet<(String, String)> = self
            .gadgets
            .iter()
            .map(|g| (g.address.clone(), g.instruction.clone()))
            .collect();
        let mut gadgets_added = 0usize;
        for g in inc.gadgets {
            if self.gadgets.len() >= MAX_CACHE_GADGETS {
                break;
            }
            if gadget_seen.insert((g.address.clone(), g.instruction.clone())) {
                self.gadgets.push(g);
                gadgets_added = gadgets_added.saturating_add(1);
            }
        }

        let strings_added = merge_string_list(
            &mut self.interesting_strings,
            &inc.interesting_strings,
            MAX_CACHE_STRINGS,
        );
        let seccomp_added = merge_string_list(
            &mut self.seccomp_rules,
            &inc.seccomp_rules,
            MAX_SECCOMP_RULES,
        );
        let notes_added = merge_string_list(&mut self.notes, &inc.notes, MAX_CACHE_NOTES);
        let _ = merge_string_list(&mut self.sources, &inc.sources, MAX_CACHE_SOURCES);

        self.updated_at_unix = self.updated_at_unix.max(inc.updated_at_unix);

        BinaryCacheMergeOutcome {
            created: false,
            symbols_added,
            gadgets_added,
            strings_added,
            seccomp_added,
            notes_added,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash() -> String {
        "a".repeat(64)
    }

    #[test]
    fn blake3_validation_and_normalization_work() {
        let upper = "0123456789ABCDEF".repeat(4);
        assert!(validate_blake3_hex(&upper));
        assert_eq!(
            normalize_blake3_hex(&format!("  {upper}\n")),
            Some(upper.to_ascii_lowercase())
        );
        assert!(!validate_blake3_hex("deadbeef"));
        assert!(!validate_blake3_hex(&"g".repeat(64)));
        assert_eq!(normalize_blake3_hex("not-a-hash"), None);
    }

    #[test]
    fn sanitize_trims_dedups_and_enforces_caps() {
        let mut entry = BinaryAnalysisCacheEntry {
            schema_version: 0,
            blake3: format!("  {}  ", "A".repeat(64)),
            binary_name: String::from("  chall  "),
            arch: Some(String::from("  x86_64 ")),
            format: Some(String::from("   ")),
            entry_point: Some(String::from(" 0x401000 ")),
            symbols: (0..260usize)
                .map(|i| BinarySymbolEntry {
                    name: format!("sym_{i}"),
                    address: format!("0x{:x}", 0x401000 + i),
                    kind: String::from("func"),
                })
                .collect(),
            gadgets: (0..150usize)
                .map(|i| BinaryGadgetEntry {
                    address: format!("0x{:x}", 0x402000 + i),
                    instruction: String::from("pop rdi; ret"),
                })
                .collect(),
            interesting_strings: vec![
                String::from(" /bin/sh "),
                String::from("/bin/sh"),
                String::from("   "),
                "x".repeat(800),
            ],
            seccomp_rules: (0..90usize).map(|i| format!("rule_{i}")).collect(),
            notes: (0..60usize).map(|i| format!("note_{i}")).collect(),
            ..BinaryAnalysisCacheEntry::default()
        };

        entry.sanitize();
        assert_eq!(entry.schema_version, BINARY_CACHE_SCHEMA_VERSION);
        assert_eq!(entry.blake3, sample_hash());
        assert_eq!(entry.binary_name, "chall");
        assert_eq!(entry.arch.as_deref(), Some("x86_64"));
        assert_eq!(entry.format, None);
        assert_eq!(entry.entry_point.as_deref(), Some("0x401000"));
        assert_eq!(entry.symbols.len(), MAX_CACHE_SYMBOLS);
        assert_eq!(entry.gadgets.len(), MAX_CACHE_GADGETS);
        assert_eq!(entry.interesting_strings.len(), 2);
        assert_eq!(
            entry.interesting_strings.get(1).map(String::len),
            Some(MAX_ITEM_CHARS)
        );
        assert_eq!(entry.seccomp_rules.len(), MAX_SECCOMP_RULES);
        assert_eq!(entry.notes.len(), MAX_CACHE_NOTES);
    }

    #[test]
    fn merge_from_is_additive_deterministic_and_respects_caps() {
        let mut base = BinaryAnalysisCacheEntry::new(sample_hash(), "vuln");
        base.arch = Some(String::from("x86_64"));
        base.protections
            .insert(String::from("canary"), String::from("unknown"));
        base.symbols.push(BinarySymbolEntry {
            name: String::from("main"),
            address: String::from("0x401100"),
            kind: String::new(),
        });
        base.interesting_strings.push(String::from("/bin/sh"));
        base.notes.push(String::from("initial note"));
        base.updated_at_unix = 100;

        let mut incoming = BinaryAnalysisCacheEntry::new(sample_hash(), "ignored_name");
        incoming.format = Some(String::from("elf"));
        incoming.entry_point = Some(String::from("0x401000"));
        incoming.libc_info = Some(String::from("glibc 2.39"));
        incoming
            .protections
            .insert(String::from("canary"), String::from("yes"));
        incoming
            .protections
            .insert(String::from("nx"), String::from("yes"));
        incoming.symbols.push(BinarySymbolEntry {
            name: String::from("main"),
            address: String::from("0x401100"),
            kind: String::from("func"),
        });
        incoming.symbols.push(BinarySymbolEntry {
            name: String::from("win"),
            address: String::from("0x401200"),
            kind: String::from("func"),
        });
        incoming.gadgets.push(BinaryGadgetEntry {
            address: String::from("0x401337"),
            instruction: String::from("pop rdi; ret"),
        });
        incoming.interesting_strings.push(String::from("/bin/sh"));
        incoming.interesting_strings.push(String::from("flag.txt"));
        incoming.seccomp_rules.push(String::from("deny execve"));
        incoming.notes.push(String::from("initial note"));
        incoming.notes.push(String::from("bof at +0x48"));
        incoming.sources.push(String::from("triage"));
        incoming.updated_at_unix = 250;

        let outcome = base.merge_from(&incoming);
        assert!(!outcome.created);
        assert_eq!(outcome.symbols_added, 1);
        assert_eq!(outcome.gadgets_added, 1);
        assert_eq!(outcome.strings_added, 1);
        assert_eq!(outcome.seccomp_added, 1);
        assert_eq!(outcome.notes_added, 1);
        assert_eq!(base.binary_name, "vuln");
        assert_eq!(base.format.as_deref(), Some("elf"));
        assert_eq!(base.libc_info.as_deref(), Some("glibc 2.39"));
        assert_eq!(
            base.protections.get("canary").map(String::as_str),
            Some("yes")
        );
        assert_eq!(base.protections.get("nx").map(String::as_str), Some("yes"));
        assert_eq!(
            base.symbols.first().map(|s| s.kind.as_str()),
            Some("func")
        );
        assert_eq!(base.symbols.len(), 2);
        assert_eq!(base.updated_at_unix, 250);
    }

    #[test]
    fn binary_cache_entry_json_and_schema_roundtrip() -> Result<(), serde_json::Error> {
        let entry = BinaryAnalysisCacheEntry::new(sample_hash(), "chall");
        let encoded = serde_json::to_string(&entry)?;
        let decoded: BinaryAnalysisCacheEntry = serde_json::from_str(&encoded)?;
        assert_eq!(entry, decoded);

        let schema = schemars::schema_for!(BinaryAnalysisCacheEntry);
        assert!(serde_json::to_string(&schema)?.contains("BinaryAnalysisCacheEntry"));
        Ok(())
    }
}
