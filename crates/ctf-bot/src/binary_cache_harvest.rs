use std::collections::BTreeSet;
use std::sync::OnceLock;

use ctf_core::binary_cache::{
    BinaryAnalysisCacheEntry, BinaryGadgetEntry, BinarySymbolEntry, MAX_CACHE_GADGETS,
    MAX_CACHE_SYMBOLS, MAX_SECCOMP_RULES, validate_blake3_hex,
};
use regex::Regex;

struct HarvestRegexes {
    ansi: Option<Regex>,
    objdump_func: Option<Regex>,
    readelf_sym: Option<Regex>,
    nm_sym: Option<Regex>,
    rop_gadget: Option<Regex>,
    one_gadget: Option<Regex>,
    seccomp_line: Option<Regex>,
    readelf_entry: Option<Regex>,
}

fn harvest_regexes() -> &'static HarvestRegexes {
    static RE: OnceLock<HarvestRegexes> = OnceLock::new();
    RE.get_or_init(|| HarvestRegexes {
        ansi: Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").ok(),
        objdump_func: Regex::new(r"^([0-9a-fA-F]{4,16})\s+<([A-Za-z_.$@][A-Za-z0-9_.@$@+-]*)>:$")
            .ok(),
        readelf_sym: Regex::new(
            r"^\s*\d+:\s+([0-9a-fA-F]{4,16})\s+\d+\s+(FUNC|OBJECT|IFUNC)\s+\S+\s+\S+\s+(\S+)\s+([A-Za-z_.$][A-Za-z0-9_.@$@-]*)",
        )
        .ok(),
        nm_sym: Regex::new(
            r"^([0-9a-fA-F]{4,16})\s+([TtWwDdBbRrVvGgSs])\s+([A-Za-z_.$][A-Za-z0-9_.@$@-]*)$",
        )
        .ok(),
        rop_gadget: Regex::new(r"^(0x[0-9a-fA-F]{3,16})\s*:\s*(.+)$").ok(),
        one_gadget: Regex::new(
            r"^(0x[0-9a-fA-F]{3,16})\s+((?:execve|posix_spawn|system)\b.+)$",
        )
        .ok(),
        seccomp_line: Regex::new(
            r"^\s*(\d{4}):\s+0x[0-9a-fA-F]{2}\s+0x[0-9a-fA-F]{2}\s+0x[0-9a-fA-F]{2}\s+0x[0-9a-fA-F]{8}\s+(.+)$",
        )
        .ok(),
        readelf_entry: Regex::new(r"(?i)^\s*Entry\s+point\s+(0x[0-9a-fA-F]+)\s*$").ok(),
    })
}

fn strip_ansi(raw: &str) -> String {
    match harvest_regexes().ansi.as_ref() {
        Some(re) => re.replace_all(raw, "").into_owned(),
        None => raw.to_owned(),
    }
}

fn normalize_hex_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex_digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_digits.is_empty() || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let stripped = hex_digits.trim_start_matches('0');
    let canonical = if stripped.is_empty() { "0" } else { stripped };
    Some(format!("0x{}", canonical.to_ascii_lowercase()))
}

fn is_nonzero_address(addr: &str) -> bool {
    addr != "0x0"
}

fn is_plausible_gadget_instruction(inst: &str) -> bool {
    let trimmed = inst.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return false;
    }
    lower.contains("ret")
        || lower.contains("syscall")
        || lower.contains("int 0x80")
        || lower.contains("jmp ")
        || lower.contains("call ")
        || lower.contains("pop ")
        || lower.contains("leave")
        || lower.contains("xchg ")
        || lower.contains("mov ")
        || lower.contains("add rsp")
        || lower.contains("sub rsp")
        || lower.contains("svc ")
        || lower.contains("br ")
        || lower.contains("blr ")
}

fn normalize_symbol_name(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .split_once("@@")
        .map_or(trimmed, |(base, _)| base)
        .to_owned()
}

fn insert_protection_if_stronger(
    entry: &mut BinaryAnalysisCacheEntry,
    key: &str,
    value: &str,
) {
    let val_clean = value.trim();
    if val_clean.is_empty() {
        return;
    }
    match entry.protections.get(key) {
        Some(existing)
            if !existing.is_empty()
                && !existing.eq_ignore_ascii_case("unknown")
                && !existing.eq_ignore_ascii_case("present") => {}
        _ => {
            entry
                .protections
                .insert(key.to_owned(), val_clean.to_owned());
        }
    }
}

fn parse_checksec_line(
    trimmed: &str,
    entry: &mut BinaryAnalysisCacheEntry,
    sources: &mut BTreeSet<&'static str>,
) {
    let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
        return;
    };
    let key_low = raw_key.trim().to_ascii_lowercase();
    let val_clean = raw_val.trim();
    if val_clean.is_empty() {
        return;
    }
    let val_low = val_clean.to_ascii_lowercase();

    match key_low.as_str() {
        "arch" => {
            if (val_low.contains("amd64")
                || val_low.contains("i386")
                || val_low.contains("aarch64")
                || val_low.contains("arm")
                || val_low.contains("mips")
                || val_low.contains("riscv")
                || val_low.contains("x86"))
                && entry.arch.is_none()
            {
                entry.arch = Some(val_clean.to_owned());
                sources.insert("checksec");
            }
        }
        "relro" => {
            if val_low.contains("full") {
                insert_protection_if_stronger(entry, "relro", "full");
                sources.insert("checksec");
            } else if val_low.contains("partial") {
                insert_protection_if_stronger(entry, "relro", "partial");
                sources.insert("checksec");
            } else if val_low.contains("no relro") || val_low == "no" || val_low == "none" {
                insert_protection_if_stronger(entry, "relro", "none");
                sources.insert("checksec");
            }
        }
        "stack" => {
            if val_low.contains("no canary") {
                insert_protection_if_stronger(entry, "canary", "no");
                sources.insert("checksec");
            } else if val_low.contains("canary") {
                insert_protection_if_stronger(entry, "canary", "yes");
                sources.insert("checksec");
            }
        }
        "nx" => {
            if val_low.contains("enabled") {
                insert_protection_if_stronger(entry, "nx", "yes");
                sources.insert("checksec");
            } else if val_low.contains("disabled") || val_low.contains("no nx") {
                insert_protection_if_stronger(entry, "nx", "no");
                sources.insert("checksec");
            }
        }
        "pie" => {
            if val_low.contains("no pie") || val_low.contains("disabled") {
                insert_protection_if_stronger(entry, "pie", val_clean);
                sources.insert("checksec");
            } else if val_low.contains("pie enabled") || val_low == "enabled" || val_low == "yes" {
                insert_protection_if_stronger(entry, "pie", "yes");
                sources.insert("checksec");
            }
        }
        "rwx" => {
            if val_low.contains("rwx") {
                insert_protection_if_stronger(entry, "rwx", val_clean);
                sources.insert("checksec");
            }
        }
        "shstk" | "ibt" | "fortify" => {
            if val_low.contains("enabled") || val_low.contains("yes") {
                insert_protection_if_stronger(entry, &key_low, "yes");
                sources.insert("checksec");
            } else if val_low.contains("disabled") || val_low.contains("no") {
                insert_protection_if_stronger(entry, &key_low, "no");
                sources.insert("checksec");
            }
        }
        _ => {}
    }
}

fn parse_readelf_phdr_line(
    trimmed: &str,
    entry: &mut BinaryAnalysisCacheEntry,
    sources: &mut BTreeSet<&'static str>,
) {
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("elf file type is ") {
        if entry.format.is_none() {
            entry.format = Some(String::from("ELF"));
        }
        if lower.contains("dyn") {
            insert_protection_if_stronger(entry, "pie", "yes");
        } else if lower.contains("exec") {
            insert_protection_if_stronger(entry, "pie", "no");
        }
        sources.insert("readelf");
        return;
    }

    if let Some(re) = harvest_regexes().readelf_entry.as_ref()
        && let Some(caps) = re.captures(trimmed)
        && let Some(raw_ep) = caps.get(1)
        && let Some(norm) = normalize_hex_address(raw_ep.as_str())
    {
        if entry.entry_point.is_none() {
            entry.entry_point = Some(norm);
        }
        sources.insert("readelf");
        return;
    }

    if trimmed.starts_with("GNU_STACK") {
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let has_rwe = tokens.iter().any(|&tok| {
            let up = tok.to_ascii_uppercase();
            up == "RWE" || (up.contains('R') && up.contains('W') && up.contains('E'))
        });
        let has_rw_only = tokens
            .iter()
            .any(|&tok| tok.eq_ignore_ascii_case("RW"));
        if has_rwe {
            insert_protection_if_stronger(entry, "nx", "no");
            sources.insert("readelf");
        } else if has_rw_only {
            insert_protection_if_stronger(entry, "nx", "yes");
            sources.insert("readelf");
        }
        return;
    }

    if trimmed.starts_with("GNU_RELRO") {
        insert_protection_if_stronger(entry, "relro", "present");
        sources.insert("readelf");
    }
}

fn push_symbol_dedup(
    entry: &mut BinaryAnalysisCacheEntry,
    seen: &mut BTreeSet<(String, String)>,
    name: String,
    address: String,
    kind: &str,
) {
    if entry.symbols.len() >= MAX_CACHE_SYMBOLS {
        return;
    }
    if name.is_empty() || address.is_empty() {
        return;
    }
    let key = (name.clone(), address.clone());
    if seen.insert(key) {
        entry.symbols.push(BinarySymbolEntry {
            name,
            address,
            kind: kind.to_owned(),
        });
    }
}

fn push_gadget_dedup(
    entry: &mut BinaryAnalysisCacheEntry,
    seen: &mut BTreeSet<(String, String)>,
    address: String,
    instruction: String,
) {
    if entry.gadgets.len() >= MAX_CACHE_GADGETS {
        return;
    }
    let inst = instruction.trim().to_owned();
    if address.is_empty() || inst.is_empty() {
        return;
    }
    if seen.insert((address.clone(), inst.clone())) {
        entry.gadgets.push(BinaryGadgetEntry {
            address,
            instruction: inst,
        });
    }
}

pub fn harvest_binary_analysis_from_outputs(
    blake3: &str,
    binary_name: &str,
    outputs: &[String],
) -> Option<BinaryAnalysisCacheEntry> {
    let trimmed_hash = blake3.trim();
    if !validate_blake3_hex(trimmed_hash) || outputs.is_empty() {
        return None;
    }

    let rx = harvest_regexes();
    let mut entry = BinaryAnalysisCacheEntry::new(trimmed_hash, binary_name);
    let mut sym_seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut gadget_seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut seccomp_seen: BTreeSet<String> = BTreeSet::new();
    let mut sources: BTreeSet<&'static str> = BTreeSet::new();

    for output in outputs {
        if output.trim().is_empty() {
            continue;
        }
        let cleaned_output = strip_ansi(output);
        for raw_line in cleaned_output.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(re) = rx.objdump_func.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(addr_m), Some(name_m)) = (caps.get(1), caps.get(2))
                && let Some(addr) = normalize_hex_address(addr_m.as_str())
                && is_nonzero_address(&addr)
            {
                let name = normalize_symbol_name(name_m.as_str());
                push_symbol_dedup(&mut entry, &mut sym_seen, name, addr, "func");
                sources.insert("objdump");
                continue;
            }

            if let Some(re) = rx.readelf_sym.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(addr_m), Some(kind_m), Some(ndx_m), Some(name_m)) =
                    (caps.get(1), caps.get(2), caps.get(3), caps.get(4))
                && !ndx_m.as_str().eq_ignore_ascii_case("UND")
                && let Some(addr) = normalize_hex_address(addr_m.as_str())
                && is_nonzero_address(&addr)
            {
                let kind = if kind_m.as_str().eq_ignore_ascii_case("OBJECT") {
                    "object"
                } else {
                    "func"
                };
                let name = normalize_symbol_name(name_m.as_str());
                push_symbol_dedup(&mut entry, &mut sym_seen, name, addr, kind);
                sources.insert("readelf");
                continue;
            }

            if let Some(re) = rx.nm_sym.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(addr_m), Some(type_m), Some(name_m)) =
                    (caps.get(1), caps.get(2), caps.get(3))
                && let Some(addr) = normalize_hex_address(addr_m.as_str())
                && is_nonzero_address(&addr)
            {
                let kind = match type_m.as_str() {
                    "T" | "t" | "W" | "w" => "func",
                    _ => "object",
                };
                let name = normalize_symbol_name(name_m.as_str());
                push_symbol_dedup(&mut entry, &mut sym_seen, name, addr, kind);
                sources.insert("nm");
                continue;
            }

            if let Some(re) = rx.one_gadget.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(addr_m), Some(desc_m)) = (caps.get(1), caps.get(2))
                && let Some(addr) = normalize_hex_address(addr_m.as_str())
                && is_nonzero_address(&addr)
            {
                let inst = format!("one_gadget: {}", desc_m.as_str().trim());
                push_gadget_dedup(&mut entry, &mut gadget_seen, addr, inst);
                sources.insert("one_gadget");
                continue;
            }

            if let Some(re) = rx.rop_gadget.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(addr_m), Some(inst_m)) = (caps.get(1), caps.get(2))
                && is_plausible_gadget_instruction(inst_m.as_str())
                && let Some(addr) = normalize_hex_address(addr_m.as_str())
                && is_nonzero_address(&addr)
            {
                let inst = inst_m
                    .as_str()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                push_gadget_dedup(&mut entry, &mut gadget_seen, addr, inst);
                sources.insert("ropgadget");
                continue;
            }

            if let Some(re) = rx.seccomp_line.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let (Some(idx_m), Some(rule_m)) = (caps.get(1), caps.get(2))
            {
                let rule_text = rule_m.as_str().trim();
                if !rule_text.is_empty() && entry.seccomp_rules.len() < MAX_SECCOMP_RULES {
                    let formatted = format!("{}: {rule_text}", idx_m.as_str());
                    if seccomp_seen.insert(formatted.clone()) {
                        entry.seccomp_rules.push(formatted);
                    }
                    sources.insert("seccomp-tools");
                }
                continue;
            }

            parse_checksec_line(trimmed, &mut entry, &mut sources);
            parse_readelf_phdr_line(trimmed, &mut entry, &mut sources);
        }
    }

    for src in sources {
        entry.sources.push(src.to_owned());
    }
    entry.sanitize();

    let has_data = entry.arch.is_some()
        || entry.format.is_some()
        || entry.entry_point.is_some()
        || !entry.protections.is_empty()
        || !entry.symbols.is_empty()
        || !entry.gadgets.is_empty()
        || !entry.interesting_strings.is_empty()
        || !entry.seccomp_rules.is_empty()
        || entry.libc_info.is_some()
        || !entry.notes.is_empty();

    has_data.then_some(entry)
}

struct AttributionRegexes {
    pwntools_header: Option<Regex>,
    readelf_file: Option<Regex>,
    objdump_file: Option<Regex>,
}

fn attribution_regexes() -> &'static AttributionRegexes {
    static RE: OnceLock<AttributionRegexes> = OnceLock::new();
    RE.get_or_init(|| AttributionRegexes {
        pwntools_header: Regex::new(r#"^\[\*\]\s+['"]([^'"]+)['"]\s*$"#).ok(),
        readelf_file: Regex::new(r"^File:\s+(.+?)\s*$").ok(),
        objdump_file: Regex::new(r"^(.+?):\s+file format\s+\S+").ok(),
    })
}

const PIPE_FILTER_COMMANDS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "awk", "gawk", "mawk", "sed", "head", "tail", "cut", "sort",
    "uniq", "wc", "tr", "tee", "less", "more", "jq", "column", "nl",
];

const DIRECT_INSPECTION_COMMANDS: &[&str] = &[
    "objdump",
    "readelf",
    "nm",
    "checksec",
    "ropgadget",
    "ropper",
    "one_gadget",
    "seccomp-tools",
    "file",
    "strings",
    "gdb",
    "r2",
    "radare2",
    "rabin2",
    "patchelf",
    "ldd",
    "ltrace",
    "strace",
    "eu-readelf",
    "llvm-objdump",
    "llvm-readelf",
    "llvm-nm",
];

fn split_candidate_entry(cand: &(String, String)) -> (&str, &str) {
    let first = cand.0.trim();
    let second = cand.1.trim();
    if !validate_blake3_hex(first) && validate_blake3_hex(second) {
        (second, first)
    } else {
        (first, second)
    }
}

fn strip_matching_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner;
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner;
    }
    trimmed
}

fn normalize_path_str(raw: &str) -> String {
    let unquoted = strip_matching_quotes(raw);
    let replaced = unquoted.replace('\\', "/");
    let is_abs = replaced.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = parts.last()
                && *last != ".."
            {
                parts.pop();
                continue;
            }
            if !is_abs {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    if is_abs {
        if parts.is_empty() {
            String::from("/")
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn path_basename(raw: &str) -> &str {
    let trimmed = strip_matching_quotes(raw).trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim()
}

fn has_so_extension(lower: &str) -> bool {
    if lower.ends_with(".so") {
        return true;
    }
    if let Some((_, tail)) = lower.split_once(".so.") {
        return !tail.is_empty() && tail.bytes().next().is_some_and(|b| b.is_ascii_digit());
    }
    false
}

fn is_libc_name(basename: &str) -> bool {
    let lower = basename.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower == "libc" || lower.starts_with("libc.so") {
        return true;
    }
    (lower.starts_with("libc-") || lower.starts_with("libc_")) && has_so_extension(&lower)
}

fn is_shared_library_name(basename: &str) -> bool {
    let lower = basename.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if is_libc_name(&lower) {
        return true;
    }
    if lower.starts_with("ld-linux")
        || lower.starts_with("ld-musl")
        || lower.starts_with("ld.so")
        || (lower.starts_with("ld-") && has_so_extension(&lower))
    {
        return true;
    }
    if lower.starts_with("lib") && has_so_extension(&lower) {
        return true;
    }
    has_so_extension(&lower)
}

fn parse_shell_commands(command: &str) -> Vec<Vec<Vec<String>>> {
    let mut commands: Vec<Vec<Vec<String>>> = Vec::new();
    let mut cur_pipeline: Vec<Vec<String>> = Vec::new();
    let mut cur_stage: Vec<String> = Vec::new();
    let mut cur_token = String::new();
    let mut has_token = false;

    let flush_token =
        |stage: &mut Vec<String>, tok: &mut String, present: &mut bool| {
            if *present {
                stage.push(std::mem::take(tok));
                *present = false;
            }
        };
    let flush_stage = |pipeline: &mut Vec<Vec<String>>, stage: &mut Vec<String>| {
        if !stage.is_empty() {
            pipeline.push(std::mem::take(stage));
        }
    };
    let flush_command = |cmds: &mut Vec<Vec<Vec<String>>>, pipeline: &mut Vec<Vec<String>>| {
        if !pipeline.is_empty() {
            cmds.push(std::mem::take(pipeline));
        }
    };

    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' | '\r' => {
                flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
            }
            '\n' | ';' => {
                flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                flush_stage(&mut cur_pipeline, &mut cur_stage);
                flush_command(&mut commands, &mut cur_pipeline);
            }
            '&' => {
                if chars.peek() == Some(&'&') {
                    let _ = chars.next();
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                    flush_stage(&mut cur_pipeline, &mut cur_stage);
                    flush_command(&mut commands, &mut cur_pipeline);
                } else if chars.peek() == Some(&'>') {
                    let _ = chars.next();
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                    let mut redir = String::from("&>");
                    if chars.peek() == Some(&'>') {
                        let _ = chars.next();
                        redir.push('>');
                    }
                    cur_stage.push(redir);
                } else {
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                    flush_stage(&mut cur_pipeline, &mut cur_stage);
                    flush_command(&mut commands, &mut cur_pipeline);
                }
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    let _ = chars.next();
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                    flush_stage(&mut cur_pipeline, &mut cur_stage);
                    flush_command(&mut commands, &mut cur_pipeline);
                } else {
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                    flush_stage(&mut cur_pipeline, &mut cur_stage);
                }
            }
            '>' | '<' => {
                let is_fd_prefix = has_token
                    && cur_token.len() == 1
                    && cur_token.bytes().all(|b| matches!(b, b'0' | b'1' | b'2'));
                if !is_fd_prefix {
                    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
                }
                let mut redir = if is_fd_prefix {
                    has_token = false;
                    std::mem::take(&mut cur_token)
                } else {
                    String::new()
                };
                redir.push(ch);
                if ch == '>' && chars.peek() == Some(&'>') {
                    let _ = chars.next();
                    redir.push('>');
                } else if chars.peek() == Some(&'&') {
                    let _ = chars.next();
                    redir.push('&');
                    while let Some(&next_ch) = chars.peek() {
                        if next_ch.is_ascii_digit() || next_ch == '-' {
                            let _ = chars.next();
                            redir.push(next_ch);
                        } else {
                            break;
                        }
                    }
                }
                cur_stage.push(redir);
            }
            '\'' => {
                has_token = true;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        break;
                    }
                    cur_token.push(inner);
                }
            }
            '"' => {
                has_token = true;
                while let Some(inner) = chars.next() {
                    if inner == '"' {
                        break;
                    }
                    if inner == '\\' {
                        if let Some(escaped) = chars.next() {
                            if matches!(escaped, '"' | '\\' | '$' | '`') {
                                cur_token.push(escaped);
                            } else {
                                cur_token.push('\\');
                                cur_token.push(escaped);
                            }
                        }
                    } else {
                        cur_token.push(inner);
                    }
                }
            }
            '\\' => {
                has_token = true;
                if let Some(escaped) = chars.next() {
                    cur_token.push(escaped);
                }
            }
            other => {
                has_token = true;
                cur_token.push(other);
            }
        }
    }

    flush_token(&mut cur_stage, &mut cur_token, &mut has_token);
    flush_stage(&mut cur_pipeline, &mut cur_stage);
    flush_command(&mut commands, &mut cur_pipeline);
    commands
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    !lhs.is_empty()
        && !lhs.starts_with('-')
        && lhs
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_standalone_redirection_token(tok: &str) -> bool {
    matches!(
        tok,
        ">" | ">>" | "<" | "1>" | "1>>" | "2>" | "2>>" | "&>" | "&>>"
    )
}

fn is_inline_redirection_token(tok: &str) -> bool {
    tok.starts_with('>')
        || tok.starts_with('<')
        || tok.starts_with("1>")
        || tok.starts_with("2>")
        || tok.starts_with("&>")
}

fn strip_redirections(tokens: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut skip_next = false;
    for tok in tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        if is_standalone_redirection_token(tok) {
            skip_next = true;
            continue;
        }
        if is_inline_redirection_token(tok) {
            continue;
        }
        out.push(tok.clone());
    }
    out
}

fn unwrap_command_prefix(tokens: &[String]) -> &[String] {
    let mut idx = 0usize;
    while let Some(tok) = tokens.get(idx) {
        if is_env_assignment_token(tok) {
            idx = idx.saturating_add(1);
            continue;
        }
        let base = path_basename(tok).to_ascii_lowercase();
        match base.as_str() {
            "env" | "sudo" | "doas" | "nice" | "nohup" | "stdbuf" => {
                idx = idx.saturating_add(1);
                while let Some(flag_tok) = tokens.get(idx) {
                    if flag_tok == "-u"
                        || flag_tok == "-i"
                        || flag_tok == "-o"
                        || flag_tok == "-e"
                        || flag_tok == "-n"
                    {
                        idx = idx.saturating_add(2);
                    } else if flag_tok.starts_with('-') || is_env_assignment_token(flag_tok) {
                        idx = idx.saturating_add(1);
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                idx = idx.saturating_add(1);
                while let Some(flag_tok) = tokens.get(idx) {
                    if flag_tok == "-k" || flag_tok == "-s" {
                        idx = idx.saturating_add(2);
                    } else if flag_tok.starts_with('-') {
                        idx = idx.saturating_add(1);
                    } else {
                        idx = idx.saturating_add(1);
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    tokens.get(idx..).unwrap_or(&[])
}

fn is_shell_wrapper_verb(verb_low: &str) -> bool {
    matches!(verb_low, "sh" | "bash" | "zsh" | "dash" | "ksh")
}

fn extract_shell_c_payload(stage: &[String]) -> Option<&str> {
    let verb = stage.first()?;
    if !is_shell_wrapper_verb(&path_basename(verb).to_ascii_lowercase()) {
        return None;
    }
    let mut iter = stage.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "-c"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('c'))
        {
            return iter.next().map(String::as_str);
        }
    }
    None
}

fn collect_effective_stages(command: &str, depth: usize, out: &mut Vec<Vec<String>>) {
    if depth > 3 {
        return;
    }
    for pipeline in parse_shell_commands(command) {
        let mut kept_in_pipeline: Vec<Vec<String>> = Vec::new();
        for raw_stage in pipeline {
            let cleaned = strip_redirections(&raw_stage);
            let unwrapped = unwrap_command_prefix(&cleaned);
            let Some(verb) = unwrapped.first() else {
                continue;
            };
            let verb_low = path_basename(verb).to_ascii_lowercase();
            if !kept_in_pipeline.is_empty() && PIPE_FILTER_COMMANDS.contains(&verb_low.as_str()) {
                continue;
            }
            if let Some(inner_cmd) = extract_shell_c_payload(unwrapped) {
                collect_effective_stages(inner_cmd, depth.saturating_add(1), out);
                continue;
            }
            kept_in_pipeline.push(unwrapped.to_vec());
        }
        out.extend(kept_in_pipeline);
    }
}

fn extract_stage_candidate_tokens(stage: &[String]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let Some(verb) = stage.first() else {
        return tokens;
    };
    let verb_low = path_basename(verb).to_ascii_lowercase();
    if verb_low == "cd" {
        return tokens;
    }
    if verb.contains('/') || verb.contains('\\') {
        tokens.push(verb.clone());
    }

    let mut skip_next_inline_code = false;
    for arg in stage.iter().skip(1) {
        if skip_next_inline_code {
            skip_next_inline_code = false;
            continue;
        }
        if matches!(verb_low.as_str(), "python" | "python3" | "perl" | "ruby" | "node")
            && (arg == "-c" || arg == "-e")
        {
            skip_next_inline_code = true;
            continue;
        }
        if arg.starts_with('-') {
            if let Some((_, rhs)) = arg.split_once('=') {
                let cleaned = strip_matching_quotes(rhs);
                if !cleaned.is_empty() {
                    tokens.push(cleaned.to_owned());
                }
            }
            continue;
        }
        let cleaned = strip_matching_quotes(arg);
        if !cleaned.is_empty() {
            tokens.push(cleaned.to_owned());
        }
    }
    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateMatchTier {
    ExactPath,
    Basename,
}

fn match_token_to_candidate(token: &str, candidate_path: &str) -> Option<CandidateMatchTier> {
    let tok_norm = normalize_path_str(token);
    let cand_norm = normalize_path_str(candidate_path);
    if tok_norm.is_empty() || cand_norm.is_empty() {
        return None;
    }
    let tok_base = path_basename(&tok_norm);
    let cand_base = path_basename(&cand_norm);
    if tok_base.is_empty() || cand_base.is_empty() {
        return None;
    }
    if is_shared_library_name(tok_base) != is_shared_library_name(cand_base) {
        return None;
    }

    let tok_has_dir = tok_norm.contains('/');
    let cand_has_dir = cand_norm.contains('/');

    if tok_norm == cand_norm {
        return Some(CandidateMatchTier::ExactPath);
    }
    if cand_has_dir {
        let suffix = format!("/{cand_norm}");
        if tok_norm.ends_with(&suffix) {
            return Some(CandidateMatchTier::ExactPath);
        }
    }
    if tok_has_dir {
        let suffix = format!("/{tok_norm}");
        if cand_norm.ends_with(&suffix) {
            return Some(CandidateMatchTier::ExactPath);
        }
    }
    if tok_has_dir && cand_has_dir {
        return None;
    }
    if tok_base == cand_base {
        return Some(CandidateMatchTier::Basename);
    }
    None
}

fn match_token_against_candidates(
    token: &str,
    candidate_binaries: &[(String, String)],
) -> Vec<(usize, CandidateMatchTier)> {
    let mut exact: Vec<(usize, CandidateMatchTier)> = Vec::new();
    let mut base: Vec<(usize, CandidateMatchTier)> = Vec::new();
    for (idx, cand) in candidate_binaries.iter().enumerate() {
        let (_, cand_path) = split_candidate_entry(cand);
        match match_token_to_candidate(token, cand_path) {
            Some(CandidateMatchTier::ExactPath) => exact.push((idx, CandidateMatchTier::ExactPath)),
            Some(CandidateMatchTier::Basename) => base.push((idx, CandidateMatchTier::Basename)),
            None => {}
        }
    }
    if !exact.is_empty() { exact } else { base }
}

pub fn resolve_command_target_binary<'a>(
    command: &str,
    candidate_binaries: &'a [(String, String)],
) -> Option<&'a (String, String)> {
    if command.trim().is_empty() || candidate_binaries.is_empty() {
        return None;
    }
    let mut stages: Vec<Vec<String>> = Vec::new();
    collect_effective_stages(command, 0, &mut stages);
    if stages.is_empty() {
        return None;
    }

    let mut matched_indices: BTreeSet<usize> = BTreeSet::new();
    let mut saw_foreign_shared_lib = false;

    for stage in &stages {
        let arg_tokens = extract_stage_candidate_tokens(stage);
        for tok in &arg_tokens {
            let matches = match_token_against_candidates(tok, candidate_binaries);
            if matches.is_empty() {
                let base = path_basename(tok);
                if is_shared_library_name(base) {
                    saw_foreign_shared_lib = true;
                }
                continue;
            }
            for (idx, _) in matches {
                matched_indices.insert(idx);
            }
        }
    }

    if saw_foreign_shared_lib || matched_indices.len() != 1 {
        return None;
    }

    matched_indices
        .iter()
        .next()
        .copied()
        .and_then(|idx| candidate_binaries.get(idx))
}

fn command_uses_direct_inspection_tool(command: &str) -> bool {
    let mut stages: Vec<Vec<String>> = Vec::new();
    collect_effective_stages(command, 0, &mut stages);
    stages.iter().any(|stage| {
        stage.first().is_some_and(|verb| {
            let low = path_basename(verb).to_ascii_lowercase();
            DIRECT_INSPECTION_COMMANDS.contains(&low.as_str())
        })
    })
}

fn command_mentions_shared_lib_arg(command: &str) -> bool {
    let mut stages: Vec<Vec<String>> = Vec::new();
    collect_effective_stages(command, 0, &mut stages);
    stages.iter().any(|stage| {
        extract_stage_candidate_tokens(stage)
            .iter()
            .any(|tok| is_shared_library_name(path_basename(tok)))
    })
}

fn extract_output_target_headers(output: &str) -> Vec<String> {
    let cleaned = strip_ansi(output);
    let rx = attribution_regexes();
    let mut headers: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let extracted = rx
            .pwntools_header
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .and_then(|c| c.get(1))
            .or_else(|| {
                rx.readelf_file
                    .as_ref()
                    .and_then(|re| re.captures(trimmed))
                    .and_then(|c| c.get(1))
            })
            .or_else(|| {
                rx.objdump_file
                    .as_ref()
                    .and_then(|re| re.captures(trimmed))
                    .and_then(|c| c.get(1))
            });
        if let Some(m) = extracted {
            let val = strip_matching_quotes(m.as_str()).trim();
            if !val.is_empty() && seen.insert(val.to_owned()) {
                headers.push(val.to_owned());
            }
        }
    }
    headers
}

fn output_has_foreign_shared_lib_signal(output: &str) -> bool {
    let cleaned = strip_ansi(output);
    let rx = harvest_regexes();
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(re) = rx.one_gadget.as_ref()
            && re.is_match(trimmed)
        {
            return true;
        }
        for tok in trimmed.split_whitespace() {
            let clean_tok = tok.trim_matches(|c: char| {
                matches!(c, '\'' | '"' | ',' | ':' | ';' | '(' | ')' | '[' | ']')
            });
            if clean_tok.is_empty() {
                continue;
            }
            let base = path_basename(clean_tok);
            if is_shared_library_name(base) {
                return true;
            }
        }
    }
    false
}

fn resolve_output_header_target<'a>(
    output: &str,
    candidate_binaries: &'a [(String, String)],
) -> Option<&'a (String, String)> {
    let headers = extract_output_target_headers(output);
    if headers.is_empty() {
        return None;
    }
    let mut matched_indices: BTreeSet<usize> = BTreeSet::new();
    for hdr in &headers {
        let matches = match_token_against_candidates(hdr, candidate_binaries);
        if matches.len() != 1 {
            return None;
        }
        if let Some((idx, _)) = matches.first() {
            matched_indices.insert(*idx);
        }
    }
    if matched_indices.len() != 1 {
        return None;
    }
    matched_indices
        .iter()
        .next()
        .copied()
        .and_then(|idx| candidate_binaries.get(idx))
}

pub fn harvest_tool_output_attributed(
    command: Option<&str>,
    output: &str,
    candidate_binaries: &[(String, String)],
) -> Option<(String, BinaryAnalysisCacheEntry)> {
    if output.trim().is_empty() || candidate_binaries.is_empty() {
        return None;
    }

    let target = match command.map(str::trim).filter(|c| !c.is_empty()) {
        Some(cmd) => {
            if let Some(resolved) = resolve_command_target_binary(cmd, candidate_binaries) {
                resolved
            } else if !command_uses_direct_inspection_tool(cmd)
                && !command_mentions_shared_lib_arg(cmd)
            {
                resolve_output_header_target(output, candidate_binaries)?
            } else {
                return None;
            }
        }
        None => {
            let headers = extract_output_target_headers(output);
            if !headers.is_empty() {
                resolve_output_header_target(output, candidate_binaries)?
            } else if candidate_binaries.len() == 1 {
                let single = candidate_binaries.first()?;
                let (_, cand_path) = split_candidate_entry(single);
                if !is_shared_library_name(path_basename(cand_path))
                    && output_has_foreign_shared_lib_signal(output)
                {
                    return None;
                }
                single
            } else {
                return None;
            }
        }
    };

    let (hash, raw_name) = split_candidate_entry(target);
    let binary_name = path_basename(raw_name);
    let entry = harvest_binary_analysis_from_outputs(hash, binary_name, &[output.to_owned()])?;
    Some((entry.blake3.clone(), entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_blake3() -> String {
        "b".repeat(64)
    }

    #[test]
    fn harvests_objdump_readelf_nm_ropgadget_one_gadget_seccomp_and_checksec() {
        let objdump_out = String::from(
            "0000000000401196 <main>:\n\
             \x20 401196: 55                    push   %rbp\n\
             0000000000401210 <win>:\n\
             \x20 401210: c3                    ret\n",
        );
        let readelf_sym_out = String::from(
            "Symbol table '.symtab' contains 60 entries:\n\
             \x20  Num:    Value          Size Type    Bind   Vis      Ndx Name\n\
             \x20   12: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND puts@GLIBC_2.2.5\n\
             \x20   44: 0000000000401210    42 FUNC    GLOBAL DEFAULT   14 win\n\
             \x20   45: 0000000000404060    64 OBJECT  GLOBAL DEFAULT   24 secret_buf\n",
        );
        let nm_out = String::from(
            "                 U printf@@GLIBC_2.2.5\n\
             0000000000401300 T helper_fn\n\
             00000000004040a0 B global_flag\n",
        );
        let rop_out = String::from(
            "Gadgets information\n\
             ============================================================\n\
             \x1b[31m0x00000000004013bb\x1b[0m : \x1b[32mpop rdi ; ret\x1b[0m\n\
             0x000000000040101a : ret\n",
        );
        let one_gadget_out = String::from(
            "0xe3afe execve(\"/bin/sh\", r15, r12)\n\
             constraints:\n\
             \x20 [r15] == NULL || r15 == NULL\n",
        );
        let seccomp_out = String::from(
            " line  CODE  JT   JF      K\n\
             =================================\n\
             \x200000: 0x20 0x00 0x00 0x00000004  A = arch\n\
             \x200001: 0x15 0x00 0x02 0xc000003e  if (A != ARCH_X86_64) goto 0004\n\
             \x200002: 0x15 0x00 0x01 0x0000003b  if (A == execve) goto 0004\n\
             \x200003: 0x06 0x00 0x00 0x7fff0000  return ALLOW\n\
             \x200004: 0x06 0x00 0x00 0x00000000  return KILL\n",
        );
        let checksec_out = String::from(
            "[*] '/work/chall'\n\
             \x20   Arch:     amd64-64-little\n\
             \x20   RELRO:    Full RELRO\n\
             \x20   Stack:    No canary found\n\
             \x20   NX:       NX enabled\n\
             \x20   PIE:      No PIE (0x400000)\n",
        );
        let readelf_l_out = String::from(
            "Elf file type is EXEC (Executable file)\n\
             Entry point 0x401060\n\
             \x20 GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10\n\
             \x20 GNU_RELRO      0x002df0 0x0000000000403df0 0x0000000000403df0 0x000210 0x000210 R   0x1\n",
        );

        let outputs = vec![
            objdump_out,
            readelf_sym_out,
            nm_out,
            rop_out,
            one_gadget_out,
            seccomp_out,
            checksec_out,
            readelf_l_out,
        ];
        let parsed = harvest_binary_analysis_from_outputs(&sample_blake3(), "chall", &outputs);
        assert!(parsed.is_some());
        if let Some(entry) = parsed {
            assert_eq!(entry.blake3, sample_blake3());
            assert_eq!(entry.binary_name, "chall");
            assert_eq!(entry.arch.as_deref(), Some("amd64-64-little"));
            assert_eq!(entry.format.as_deref(), Some("ELF"));
            assert_eq!(entry.entry_point.as_deref(), Some("0x401060"));
            assert_eq!(
                entry.protections.get("relro").map(String::as_str),
                Some("full")
            );
            assert_eq!(
                entry.protections.get("canary").map(String::as_str),
                Some("no")
            );
            assert_eq!(
                entry.protections.get("nx").map(String::as_str),
                Some("yes")
            );
            assert!(
                entry
                    .protections
                    .get("pie")
                    .is_some_and(|v| v.contains("No PIE"))
            );

            assert!(
                entry
                    .symbols
                    .iter()
                    .any(|s| s.name == "main" && s.address == "0x401196" && s.kind == "func")
            );
            assert!(
                entry
                    .symbols
                    .iter()
                    .any(|s| s.name == "win" && s.address == "0x401210" && s.kind == "func")
            );
            assert_eq!(
                entry.symbols.iter().filter(|s| s.name == "win").count(),
                1
            );
            assert!(
                entry
                    .symbols
                    .iter()
                    .any(|s| s.name == "secret_buf" && s.address == "0x404060" && s.kind == "object")
            );
            assert!(
                entry
                    .symbols
                    .iter()
                    .any(|s| s.name == "helper_fn" && s.address == "0x401300" && s.kind == "func")
            );
            assert!(
                entry
                    .symbols
                    .iter()
                    .any(|s| s.name == "global_flag" && s.address == "0x4040a0" && s.kind == "object")
            );
            assert!(!entry.symbols.iter().any(|s| s.name == "puts"));

            assert!(entry.gadgets.iter().any(|g| {
                g.address == "0x4013bb" && g.instruction == "pop rdi ; ret"
            }));
            assert!(entry.gadgets.iter().any(|g| {
                g.address == "0x40101a" && g.instruction == "ret"
            }));
            assert!(entry.gadgets.iter().any(|g| {
                g.address == "0xe3afe" && g.instruction.starts_with("one_gadget: execve(")
            }));

            assert_eq!(entry.seccomp_rules.len(), 5);
            assert!(
                entry
                    .seccomp_rules
                    .iter()
                    .any(|r| r.contains("if (A == execve) goto 0004"))
            );
            assert!(entry.sources.iter().any(|s| s == "objdump"));
            assert!(entry.sources.iter().any(|s| s == "readelf"));
            assert!(entry.sources.iter().any(|s| s == "nm"));
            assert!(entry.sources.iter().any(|s| s == "ropgadget"));
            assert!(entry.sources.iter().any(|s| s == "one_gadget"));
            assert!(entry.sources.iter().any(|s| s == "seccomp-tools"));
            assert!(entry.sources.iter().any(|s| s == "checksec"));
        }
    }

    #[test]
    fn returns_none_on_invalid_blake3_or_no_recognized_outputs() {
        assert!(
            harvest_binary_analysis_from_outputs(
                "not-a-blake3",
                "chall",
                &[String::from("0000000000401196 <main>:")]
            )
            .is_none()
        );
        assert!(harvest_binary_analysis_from_outputs(&sample_blake3(), "chall", &[]).is_none());
        assert!(
            harvest_binary_analysis_from_outputs(
                &sample_blake3(),
                "chall",
                &[String::from("plain unrelated text\njust numbers 12345\n")]
            )
            .is_none()
        );
    }

    #[test]
    fn readelf_rwe_gnu_stack_marks_nx_disabled_and_dyn_marks_pie_enabled() {
        let out = String::from(
            "Elf file type is DYN (Position-Independent Executable file)\n\
             Entry point 0x1080\n\
             \x20 GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RWE 0x10\n",
        );
        let parsed = harvest_binary_analysis_from_outputs(&sample_blake3(), "pie_rwx", &[out]);
        assert!(parsed.is_some());
        if let Some(entry) = parsed {
            assert_eq!(entry.entry_point.as_deref(), Some("0x1080"));
            assert_eq!(entry.protections.get("nx").map(String::as_str), Some("no"));
            assert_eq!(entry.protections.get("pie").map(String::as_str), Some("yes"));
        }
    }

    #[test]
    fn wave15_resolve_command_target_binary_distinguishes_libc_and_main_binary() {
        let hash_vuln = "a".repeat(64);
        let hash_libc = "c".repeat(64);
        let hash_ld = "d".repeat(64);
        let candidates = vec![
            (hash_vuln.clone(), String::from("dist/vuln")),
            (hash_libc.clone(), String::from("libc.so.6")),
            (hash_ld.clone(), String::from("ld-linux-x86-64.so.2")),
        ];

        assert_eq!(
            resolve_command_target_binary("checksec --file=./dist/vuln", &candidates),
            candidates.first()
        );
        assert_eq!(
            resolve_command_target_binary(
                r#"ROPgadget --binary "/work/challenge/libc.so.6" --only "pop|ret""#,
                &candidates
            ),
            candidates.get(1)
        );
        assert_eq!(
            resolve_command_target_binary("readelf -s /lib64/ld-linux-x86-64.so.2", &candidates),
            candidates.get(2)
        );
        assert_eq!(
            resolve_command_target_binary(
                "objdump -d ./dist/vuln | grep -i libc.so.6 | head -n 20",
                &candidates
            ),
            candidates.first()
        );
        assert_eq!(
            resolve_command_target_binary(
                r#"bash -c "timeout 10 readelf -l ./dist/vuln 2>/dev/null""#,
                &candidates
            ),
            candidates.first()
        );
        assert!(
            resolve_command_target_binary("objdump -d ./dist/vuln && objdump -d ./libc.so.6", &candidates)
                .is_none()
        );
        assert!(resolve_command_target_binary("file ./dist/vuln ./libc.so.6", &candidates).is_none());
        assert!(resolve_command_target_binary("python3 solve_vuln.py", &candidates).is_none());

        let only_vuln = vec![(hash_vuln.clone(), String::from("vuln"))];
        assert!(
            resolve_command_target_binary(
                "ROPgadget --binary /lib/x86_64-linux-gnu/libc.so.6",
                &only_vuln
            )
            .is_none()
        );
        assert!(
            resolve_command_target_binary("readelf -s /lib64/ld-linux-x86-64.so.2", &only_vuln)
                .is_none()
        );
        assert!(
            resolve_command_target_binary("nm -D ./libcrypto.so.3", &only_vuln).is_none()
        );
        assert!(
            resolve_command_target_binary(
                "readelf -l ./vuln && ROPgadget --binary /lib/x86_64-linux-gnu/libc.so.6",
                &only_vuln
            )
            .is_none()
        );

        let same_basename = vec![
            ("1".repeat(64), String::from("dist/vuln")),
            ("2".repeat(64), String::from("backup/vuln")),
        ];
        assert_eq!(
            resolve_command_target_binary("objdump -d ./dist/vuln", &same_basename),
            same_basename.first()
        );
        assert!(resolve_command_target_binary("objdump -d ./vuln", &same_basename).is_none());
    }

    #[test]
    fn wave15_harvest_tool_output_attributed_prevents_libc_poisoning_and_ambiguity() {
        let hash_vuln = "a".repeat(64);
        let hash_libc = "c".repeat(64);
        let both = vec![
            (hash_vuln.clone(), String::from("vuln")),
            (hash_libc.clone(), String::from("libc.so.6")),
        ];
        let only_vuln = vec![(hash_vuln.clone(), String::from("vuln"))];

        let libc_rop_out = "0x000000000002a3e5 : pop rdi ; ret\n0x0000000000029139 : ret\n";

        let libc_res = harvest_tool_output_attributed(
            Some("ROPgadget --binary ./libc.so.6 --only 'pop|ret'"),
            libc_rop_out,
            &both,
        );
        assert!(libc_res.is_some());
        if let Some((target_hash, entry)) = libc_res {
            assert_eq!(target_hash, hash_libc);
            assert_eq!(entry.binary_name, "libc.so.6");
            assert!(entry.gadgets.iter().any(|g| g.address == "0x2a3e5"));
        }

        assert!(
            harvest_tool_output_attributed(
                Some("ROPgadget --binary /lib/x86_64-linux-gnu/libc.so.6"),
                libc_rop_out,
                &only_vuln,
            )
            .is_none()
        );

        assert!(harvest_tool_output_attributed(None, libc_rop_out, &both).is_none());

        let one_gadget_out = "0xe3afe execve(\"/bin/sh\", r15, r12)\n";
        assert!(harvest_tool_output_attributed(None, one_gadget_out, &only_vuln).is_none());

        let vuln_checksec_out = "[*] '/work/vuln'\n    Arch:     amd64-64-little\n    PIE:      No PIE (0x400000)\n";
        let from_script = harvest_tool_output_attributed(
            Some("python3 inspect_target.py"),
            vuln_checksec_out,
            &both,
        );
        assert!(from_script.is_some());
        if let Some((target_hash, entry)) = from_script {
            assert_eq!(target_hash, hash_vuln);
            assert_eq!(entry.binary_name, "vuln");
            assert!(
                entry
                    .protections
                    .get("pie")
                    .is_some_and(|v| v.contains("No PIE"))
            );
        }

        let libc_checksec_out = "[*] '/lib/x86_64-linux-gnu/libc.so.6'\n    Arch:     amd64-64-little\n    PIE:      PIE enabled\n";
        assert!(harvest_tool_output_attributed(None, libc_checksec_out, &only_vuln).is_none());

        let vuln_objdump_out = "0000000000401196 <main>:\n  401196: 55 push %rbp\n";
        let single_unattributed = harvest_tool_output_attributed(None, vuln_objdump_out, &only_vuln);
        assert!(single_unattributed.is_some());
        if let Some((target_hash, entry)) = single_unattributed {
            assert_eq!(target_hash, hash_vuln);
            assert!(entry.symbols.iter().any(|s| s.name == "main"));
        }
    }
}
