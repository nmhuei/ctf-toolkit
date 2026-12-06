use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use ctf_core::binary_cache::BinaryAnalysisCacheEntry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{BinaryTriage, TriageReport};
use ctf_solver::escalate::{ESCALATE_SCHEMA_VERSION, PolicyMode, StagePlan, VerifierKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_MANIFEST_FILES: usize = 40;
const MANIFEST_SNIFF_BYTES: usize = 4 * 1024;
pub(super) const MAX_TRIAGE_SUMMARY_CHARS: usize = 2_600;

fn dir_has_real_artifacts(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        !matches!(
            name_str.as_ref(),
            "triage.json" | "metadata.json" | "flag.txt" | "workspace.db"
        )
    })
}

pub fn detect_artifact_dir(challenge_dir: &Path) -> &'static str {
    let challenge_sub = challenge_dir.join("challenge");
    let chall_sub = challenge_dir.join("chall");
    let has_challenge = challenge_sub.is_dir();
    let has_chall = chall_sub.is_dir();
    if has_challenge && has_chall {
        if dir_has_real_artifacts(&challenge_sub) {
            "challenge"
        } else if dir_has_real_artifacts(&chall_sub) {
            "chall"
        } else {
            "challenge"
        }
    } else if has_challenge {
        "challenge"
    } else if has_chall {
        "chall"
    } else {
        "."
    }
}

fn format_human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn sniff_artifact_kind(path: &Path, size_bytes: u64) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::from("-");
    };
    let mut buf = [0u8; MANIFEST_SNIFF_BYTES];
    let n = file.read(&mut buf).unwrap_or(0);
    let sample = buf.get(..n).unwrap_or(&[]);
    if sample.is_empty() {
        return String::from("empty");
    }
    if sample.starts_with(b"\x7fELF") {
        return String::from("ELF");
    }
    if sample.starts_with(b"PK\x03\x04") || sample.starts_with(b"PK\x05\x06") {
        return String::from("ZIP");
    }
    if sample.starts_with(b"\x89PNG\r\n\x1a\n") {
        return String::from("PNG");
    }
    if sample.starts_with(&[0xff, 0xd8, 0xff]) {
        return String::from("JPEG");
    }
    if sample.starts_with(b"%PDF-") {
        return String::from("PDF");
    }
    if sample.starts_with(b"SQLite format 3\0") {
        return String::from("SQLite");
    }
    if sample.starts_with(&[0x1f, 0x8b]) {
        return String::from("GZIP");
    }
    if sample.starts_with(b"\x00asm") {
        return String::from("WASM");
    }
    if sample.starts_with(&[0xd4, 0xc3, 0xb2, 0xa1])
        || sample.starts_with(&[0xa1, 0xb2, 0xc3, 0xd4])
        || sample.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a])
    {
        return String::from("PCAP");
    }
    if sample.starts_with(b"MZ") {
        return String::from("PE");
    }
    if sample.contains(&0u8) {
        return String::from("binary");
    }
    let valid_slice = match std::str::from_utf8(sample) {
        Ok(s) => Some(s),
        Err(err) if err.error_len().is_none() => sample
            .get(..err.valid_up_to())
            .and_then(|s| std::str::from_utf8(s).ok()),
        Err(_) => None,
    };
    if let Some(text) = valid_slice {
        if size_bytes <= 256 * 1024
            && let Ok(full_text) = std::fs::read_to_string(path)
        {
            let lines = full_text.lines().count();
            return format!("text ({lines}L)");
        }
        let approx_lines = text.lines().count();
        return format!("text (~{approx_lines}+L)");
    }
    String::from("binary")
}

pub fn format_artifact_manifest(
    challenge_dir: &Path,
    _worker_dir: &Path,
    literal_files: &[String],
) -> String {
    let header = format!(
        "Read root: `{}` (join Read root + Artifact path for read_file)",
        challenge_dir.display()
    );
    if literal_files.is_empty() {
        return format!("{header}\n- (inspect challenge directory)");
    }
    let mut lines = Vec::with_capacity(literal_files.len().min(MAX_MANIFEST_FILES) + 4);
    lines.push(header);
    lines.push(String::from("| Artifact | Size | Kind |"));
    lines.push(String::from("|---|---:|---|"));
    for rel in literal_files.iter().take(MAX_MANIFEST_FILES) {
        let full = challenge_dir.join(rel);
        let (size_str, kind_str) = match std::fs::metadata(&full) {
            Ok(meta) if meta.is_file() => (
                format_human_size(meta.len()),
                sniff_artifact_kind(&full, meta.len()),
            ),
            Ok(meta) if meta.is_dir() => (String::from("-"), String::from("dir")),
            _ => (String::from("-"), String::from("-")),
        };
        let safe_rel = rel.replace('|', "\\|");
        lines.push(format!("| `{safe_rel}` | {size_str} | {kind_str} |"));
    }
    if literal_files.len() > MAX_MANIFEST_FILES {
        let omitted = literal_files.len().saturating_sub(MAX_MANIFEST_FILES);
        lines.push(format!("| *(+{omitted} more files)* | - | - |"));
    }
    lines.join("\n")
}

pub(super) fn cap_head_tail_chars(raw: &str, max_chars: usize) -> String {
    let total = raw.chars().count();
    if total <= max_chars {
        return raw.to_owned();
    }
    if max_chars <= 32 {
        return raw.chars().take(max_chars).collect();
    }
    let marker_overhead = 36usize;
    let keep = max_chars.saturating_sub(marker_overhead);
    let head_len = (keep.saturating_mul(2)) / 3;
    let tail_len = keep.saturating_sub(head_len);
    let omitted = total.saturating_sub(head_len.saturating_add(tail_len));
    let head: String = raw.chars().take(head_len).collect();
    let tail: String = raw
        .chars()
        .skip(total.saturating_sub(tail_len))
        .collect();
    format!("{head}\n... [{omitted} chars omitted] ...\n{tail}")
}

pub(super) fn truncate_utf8_lines(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = input.get(..end).unwrap_or("");
    if let Some(last_nl) = prefix.rfind('\n')
        && last_nl >= end / 2
    {
        return prefix.get(..last_nl).unwrap_or(prefix);
    }
    prefix
}

pub(super) fn format_literal_list(items: &[String], empty_fallback: &str) -> String {
    if items.is_empty() {
        return empty_fallback.to_owned();
    }
    items
        .iter()
        .map(|item| format!("- `{item}`"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_compact_literal_list(
    items: &[String],
    max_items: usize,
    empty_fallback: &str,
) -> String {
    if items.is_empty() {
        return empty_fallback.to_owned();
    }
    let limit = max_items.max(1);
    let mut lines: Vec<String> = items
        .iter()
        .take(limit)
        .map(|item| format!("- `{item}`"))
        .collect();
    if items.len() > limit {
        let omitted = items.len().saturating_sub(limit);
        lines.push(format!("- *(+{omitted} more)*"));
    }
    lines.join("\n")
}

fn opt_bool_label(val: Option<bool>) -> &'static str {
    match val {
        Some(true) => "on",
        Some(false) => "off",
        None => "?",
    }
}

fn join_capped(items: &[String], max_items: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max_items).map(String::as_str).collect();
    let extra = items.len().saturating_sub(shown.len());
    if extra > 0 {
        format!("{} (+{extra} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

fn truncate_manifest_chars(raw: &str, max_chars: usize) -> String {
    let clean = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= max_chars {
        return clean;
    }
    if max_chars > 3 {
        let clipped: String = clean.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{clipped}...")
    } else {
        clean.chars().take(max_chars).collect()
    }
}

pub fn join_capped_chars(items: &[String], sep: &str, max_chars: usize) -> String {
    if items.is_empty() || max_chars == 0 {
        return String::new();
    }
    let sep_chars = sep.chars().count();
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut included = 0usize;

    for (idx, item) in items.iter().enumerate() {
        let item_chars = item.chars().count();
        let remaining_after = items.len().saturating_sub(idx.saturating_add(1));
        let reserve = if remaining_after > 0 {
            format!(" (+{remaining_after} more)").chars().count()
        } else {
            0
        };
        let add_sep = if included == 0 { 0 } else { sep_chars };
        let next_total = out_chars.saturating_add(add_sep).saturating_add(item_chars);
        if included > 0 && next_total.saturating_add(reserve) > max_chars {
            break;
        }
        if included == 0 && item_chars > max_chars {
            return truncate_manifest_chars(item, max_chars);
        }
        if included > 0 {
            out.push_str(sep);
            out_chars = out_chars.saturating_add(sep_chars);
        }
        out.push_str(item);
        out_chars = out_chars.saturating_add(item_chars);
        included = included.saturating_add(1);
    }

    let omitted = items.len().saturating_sub(included);
    if omitted > 0 {
        let suffix = format!(" (+{omitted} more)");
        if out_chars.saturating_add(suffix.chars().count()) <= max_chars {
            out.push_str(&suffix);
        }
    }
    out
}

pub fn format_binary_cache_markdown(
    entries: &[BinaryAnalysisCacheEntry],
    max_chars: usize,
) -> String {
    if entries.is_empty() || max_chars == 0 {
        return String::new();
    }
    let header = String::from("## Cached Binary Analysis (Reusable Verified Metadata)");
    let mut entry_lines: Vec<String> = Vec::new();
    for entry in entries.iter().take(6) {
        let name = if entry.binary_name.trim().is_empty() {
            "binary"
        } else {
            entry.binary_name.trim()
        };
        let b3_short: String = entry.blake3.chars().take(12).collect();
        let mut head_parts: Vec<String> = Vec::new();
        if let Some(ref fmt) = entry.format
            && !fmt.trim().is_empty()
        {
            head_parts.push(fmt.trim().to_owned());
        }
        if let Some(ref arch) = entry.arch
            && !arch.trim().is_empty()
        {
            head_parts.push(arch.trim().to_owned());
        }
        if let Some(ref ep) = entry.entry_point
            && !ep.trim().is_empty()
        {
            head_parts.push(format!("entry={}", ep.trim()));
        }
        if let Some(ref libc) = entry.libc_info
            && !libc.trim().is_empty()
        {
            head_parts.push(format!("libc={}", truncate_manifest_chars(libc, 64)));
        }
        if !entry.protections.is_empty() {
            let prots: Vec<String> = entry
                .protections
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            head_parts.push(join_capped_chars(&prots, ", ", 120));
        }
        let head_meta = if head_parts.is_empty() {
            String::new()
        } else {
            format!(": {}", head_parts.join(" | "))
        };
        if b3_short.is_empty() {
            entry_lines.push(format!("- `{name}`{head_meta}"));
        } else {
            entry_lines.push(format!("- `{name}` (b3={b3_short}){head_meta}"));
        }

        if !entry.symbols.is_empty() {
            let syms: Vec<String> = entry
                .symbols
                .iter()
                .take(16)
                .map(|s| {
                    if s.kind.trim().is_empty() {
                        format!("{}@{}", s.name.trim(), s.address.trim())
                    } else {
                        format!("{}({})@{}", s.name.trim(), s.kind.trim(), s.address.trim())
                    }
                })
                .collect();
            entry_lines.push(format!(
                "  - Symbols: {}",
                join_capped_chars(&syms, ", ", 220)
            ));
        }
        if !entry.gadgets.is_empty() {
            let gadgets: Vec<String> = entry
                .gadgets
                .iter()
                .take(12)
                .map(|g| format!("{}: {}", g.address.trim(), g.instruction.trim()))
                .collect();
            entry_lines.push(format!(
                "  - Gadgets: {}",
                join_capped_chars(&gadgets, "; ", 220)
            ));
        }
        if !entry.seccomp_rules.is_empty() {
            entry_lines.push(format!(
                "  - Seccomp: {}",
                join_capped_chars(&entry.seccomp_rules, "; ", 180)
            ));
        }
        if !entry.interesting_strings.is_empty() {
            entry_lines.push(format!(
                "  - Strings: {}",
                join_capped_chars(&entry.interesting_strings, ", ", 180)
            ));
        }
        if !entry.notes.is_empty() {
            entry_lines.push(format!(
                "  - Notes: {}",
                join_capped_chars(&entry.notes, "; ", 180)
            ));
        }
    }

    let Some(first_line) = entry_lines.first() else {
        return String::new();
    };
    let min_needed = header
        .chars()
        .count()
        .saturating_add(1)
        .saturating_add(first_line.chars().count());
    if min_needed > max_chars {
        return String::new();
    }

    let mut out_lines = vec![header];
    let mut used_chars = out_lines
        .first()
        .map_or(0, |h| h.chars().count());
    for line in entry_lines {
        let add = line.chars().count().saturating_add(1);
        if used_chars.saturating_add(add) > max_chars {
            break;
        }
        used_chars = used_chars.saturating_add(add);
        out_lines.push(line);
    }
    out_lines.join("\n")
}

fn is_primary_binary_role(role: Option<&str>) -> bool {
    role.is_some_and(|r| {
        let trimmed = r.trim();
        trimmed.eq_ignore_ascii_case("executable") || trimmed.eq_ignore_ascii_case("target")
    })
}

fn libc_offset_priority(raw: &str) -> u8 {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("/bin/sh")
        || lower.contains("bin_sh")
        || lower.contains("environ")
        || lower.contains("_io_2_1_stdout_")
    {
        0
    } else if lower.contains("system")
        || lower.contains("execve")
        || lower.contains("_io_2_1_stdin_")
        || lower.contains("_io_2_1_stderr_")
        || lower.contains("__free_hook")
        || lower.contains("__malloc_hook")
    {
        1
    } else {
        2
    }
}

fn prioritize_libc_offsets(offsets: &[String]) -> Vec<String> {
    let mut indexed: Vec<(u8, usize, &String)> = offsets
        .iter()
        .enumerate()
        .map(|(idx, s)| (libc_offset_priority(s), idx, s))
        .collect();
    indexed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    indexed.into_iter().map(|(_, _, s)| s.clone()).collect()
}

pub fn format_triage_fields(triage: Option<&TriageReport>) -> (String, String, String) {
    let Some(report) = triage else {
        return (String::new(), String::new(), String::new());
    };
    let primary_binary = report
        .binaries
        .iter()
        .find(|b| is_primary_binary_role(b.role.as_deref()))
        .or_else(|| report.binaries.first());
    let binary_path = primary_binary
        .map(|b| b.path.clone())
        .unwrap_or_default();
    let elf_mitigations = primary_binary
        .and_then(|b| b.mitigations.as_ref())
        .map(|m| {
            let mut parts = vec![
                format!("nx={}", opt_bool_label(m.nx)),
                format!("pie={}", opt_bool_label(m.pie)),
                format!("relro={:?}", m.relro).to_ascii_lowercase(),
                format!("canary={}", opt_bool_label(m.canary)),
                format!("stripped={}", opt_bool_label(m.stripped)),
            ];
            if let Some(ref glibc) = m.glibc_hint
                && !glibc.trim().is_empty()
            {
                parts.push(format!("glibc={}", glibc.trim()));
            }
            if let Some(ref interp) = m.interpreter
                && !interp.trim().is_empty()
            {
                parts.push(format!("interp={}", interp.trim()));
            }
            parts.join(", ")
        })
        .unwrap_or_default();

    let mut summary_lines = Vec::new();
    summary_lines.push(format!(
        "- Files: {} ({})",
        report.file_count,
        format_human_size(report.total_bytes)
    ));
    if !report.signals.is_empty() {
        summary_lines.push(format!(
            "- Signals: {}",
            join_capped_chars(&report.signals, ", ", 220)
        ));
    }
    if let Some(container) = &report.container {
        let mut parts = Vec::new();
        if container.runtime_libc_mismatch {
            parts.push(String::from(
                "**WARNING: runtime_libc_mismatch (container libc differs from host; test against container/bundled libc)**",
            ));
        }
        if let Some(ref base) = container.runtime_base_image
            && !base.trim().is_empty()
        {
            parts.push(format!("runtime_base={}", base.trim()));
        }
        if let Some(ref inferred) = container.inferred_libc
            && !inferred.trim().is_empty()
        {
            parts.push(format!("inferred_libc={}", inferred.trim()));
        }
        if let Some(ref host) = container.host_libc
            && !host.trim().is_empty()
        {
            parts.push(format!("host_libc={}", host.trim()));
        }
        if !container.services.is_empty() {
            parts.push(format!(
                "services=[{}]",
                join_capped_chars(&container.services, ", ", 120)
            ));
        }
        if !container.exposed_ports.is_empty() {
            let ports: Vec<String> = container
                .exposed_ports
                .iter()
                .map(ToString::to_string)
                .collect();
            parts.push(format!("ports=[{}]", join_capped_chars(&ports, ", ", 80)));
        }
        if !container.base_images.is_empty() {
            parts.push(format!(
                "images=[{}]",
                join_capped_chars(&container.base_images, ", ", 120)
            ));
        }
        if !container.env_keys.is_empty() {
            parts.push(format!(
                "env_keys=[{}]",
                join_capped_chars(&container.env_keys, ", ", 140)
            ));
        }
        if !container.dns_servers.is_empty() {
            parts.push(format!(
                "dns=[{}]",
                join_capped_chars(&container.dns_servers, ", ", 80)
            ));
        }
        if !container.networks.is_empty() {
            parts.push(format!(
                "networks=[{}]",
                join_capped_chars(&container.networks, ", ", 80)
            ));
        }
        if !container.aliases.is_empty() {
            parts.push(format!(
                "aliases=[{}]",
                join_capped_chars(&container.aliases, ", ", 80)
            ));
        }
        if !container.extra_hosts.is_empty() {
            parts.push(format!(
                "extra_hosts=[{}]",
                join_capped_chars(&container.extra_hosts, ", ", 80)
            ));
        }
        if !container.links.is_empty() {
            parts.push(format!(
                "links=[{}]",
                join_capped_chars(&container.links, ", ", 80)
            ));
        }
        if !parts.is_empty() {
            summary_lines.push(format!("- Container: {}", parts.join(" | ")));
        }
    }
    if let Some(web) = &report.web {
        let mut topo_parts = Vec::new();
        if !web.frameworks.is_empty() {
            topo_parts.push(format!(
                "frameworks=[{}]",
                join_capped_chars(&web.frameworks, ", ", 120)
            ));
        }
        if !web.languages.is_empty() {
            topo_parts.push(format!(
                "langs=[{}]",
                join_capped_chars(&web.languages, ", ", 80)
            ));
        }
        if !web.endpoints.is_empty() {
            topo_parts.push(format!(
                "endpoints=[{}]",
                join_capped_chars(&web.endpoints, ", ", 180)
            ));
        }
        if !web.routes.is_empty() {
            topo_parts.push(format!(
                "routes=[{}]",
                join_capped_chars(&web.routes, ", ", 160)
            ));
        }
        if let Some(ref tls) = web.tls_config
            && !tls.trim().is_empty()
        {
            topo_parts.push(format!("tls={}", truncate_manifest_chars(tls, 90)));
        }
        if let Some(ref dns) = web.dns_config
            && !dns.trim().is_empty()
        {
            topo_parts.push(format!("dns={}", truncate_manifest_chars(dns, 90)));
        }
        if !web.runtime_env_hints.is_empty() {
            topo_parts.push(format!(
                "env_hints=[{}]",
                join_capped_chars(&web.runtime_env_hints, ", ", 140)
            ));
        }
        if !topo_parts.is_empty() {
            summary_lines.push(format!("- Web: {}", topo_parts.join(" | ")));
        }

        let mut sec_parts = Vec::new();
        if !web.security_headers.is_empty() {
            sec_parts.push(format!(
                "headers=[{}]",
                join_capped_chars(&web.security_headers, ", ", 180)
            ));
        }
        if !web.cookie_flags.is_empty() {
            sec_parts.push(format!(
                "cookies=[{}]",
                join_capped_chars(&web.cookie_flags, ", ", 120)
            ));
        }
        if !web.bot_constraints.is_empty() {
            sec_parts.push(format!(
                "bot=[{}]",
                join_capped_chars(&web.bot_constraints, ", ", 120)
            ));
        }
        if !web.dom_sinks.is_empty() {
            sec_parts.push(format!(
                "dom_sinks=[{}]",
                join_capped_chars(&web.dom_sinks, ", ", 140)
            ));
        }
        if !web.cdn_origins.is_empty() {
            sec_parts.push(format!(
                "cdn=[{}]",
                join_capped_chars(&web.cdn_origins, ", ", 120)
            ));
        }
        if !web.interesting_files.is_empty() {
            sec_parts.push(format!(
                "files=[{}]",
                join_capped_chars(&web.interesting_files, ", ", 140)
            ));
        }
        if !sec_parts.is_empty() {
            summary_lines.push(format!("- Web security/DOM: {}", sec_parts.join(" | ")));
        }
    }

    let mut ordered_binaries: Vec<&BinaryTriage> = report.binaries.iter().collect();
    ordered_binaries.sort_by_key(|b| usize::from(!is_primary_binary_role(b.role.as_deref())));

    for bin in ordered_binaries.into_iter().take(6) {
        let mut details = vec![format!("{} {}-bit {}", bin.arch, bin.bits, bin.endian)];
        if let Some(ref role) = bin.role
            && !role.trim().is_empty()
        {
            details.push(format!("role={}", role.trim()));
        }
        if let Some(ref lang) = bin.language
            && !lang.trim().is_empty()
        {
            details.push(format!("lang={}", lang.trim()));
        }
        if let Some(ep) = bin.entry_point {
            details.push(format!("entry=0x{ep:x}"));
        }
        if bin.statically_linked {
            details.push(String::from("static=yes"));
        }
        if let Some(m) = &bin.mitigations {
            let mut mit = format!(
                "nx={} pie={} relro={:?} canary={} stripped={}",
                opt_bool_label(m.nx),
                opt_bool_label(m.pie),
                m.relro,
                opt_bool_label(m.canary),
                opt_bool_label(m.stripped)
            );
            if let Some(f) = bin.fortify {
                mit.push_str(&format!(" fortify={}", opt_bool_label(Some(f))));
            }
            if let Some(ref g) = m.glibc_hint
                && !g.trim().is_empty()
            {
                mit.push_str(&format!(" glibc={}", g.trim()));
            }
            details.push(mit);
        } else if let Some(f) = bin.fortify {
            details.push(format!("fortify={}", opt_bool_label(Some(f))));
        }
        if bin.rwx_segments {
            details.push(String::from("rwx=yes"));
        }
        if bin.seccomp_bpf_detected {
            details.push(String::from("seccomp_bpf=yes"));
        }
        if !bin.static_calls.is_empty() {
            details.push(format!(
                "static_calls=[{}]",
                join_capped_chars(&bin.static_calls, ", ", 160)
            ));
        }
        if !bin.needed_libs.is_empty() {
            details.push(format!(
                "libs=[{}]",
                join_capped_chars(&bin.needed_libs, ", ", 120)
            ));
        }
        if !bin.user_symbols.is_empty() {
            details.push(format!(
                "user_syms=[{}]",
                join_capped_chars(&bin.user_symbols, ", ", 160)
            ));
        }
        if !bin.detected_crates.is_empty() {
            details.push(format!(
                "crates=[{}]",
                join_capped_chars(&bin.detected_crates, ", ", 120)
            ));
        }
        if !bin.libc_offsets.is_empty() {
            let prioritized = prioritize_libc_offsets(&bin.libc_offsets);
            details.push(format!(
                "libc_offsets=[{}]",
                join_capped_chars(&prioritized, ", ", 200)
            ));
        }
        if !bin.embedded_tables.is_empty() {
            details.push(format!(
                "tables=[{}]",
                join_capped_chars(&bin.embedded_tables, ", ", 120)
            ));
        }
        if !bin.imports.is_empty() {
            details.push(format!(
                "imports=[{}]",
                join_capped_chars(&bin.imports, ", ", 140)
            ));
        }
        if !bin.interesting_strings.is_empty() {
            details.push(format!(
                "strings=[{}]",
                join_capped_chars(&bin.interesting_strings, ", ", 140)
            ));
        }
        summary_lines.push(format!("- Binary `{}`: {}", bin.path, details.join(" | ")));
    }
    for arch in report.archives.iter().take(4) {
        let mut parts = vec![format!(
            "{} ({} entries, encrypted={})",
            arch.kind, arch.entry_count, arch.encrypted_count
        )];
        if arch.trailing_bytes_after_eocd > 0 {
            parts.push(format!("trailing={} B", arch.trailing_bytes_after_eocd));
        }
        if !arch.header_anomalies.is_empty() {
            parts.push(format!(
                "anomalies=[{}]",
                join_capped(&arch.header_anomalies, 4)
            ));
        }
        if !arch.entries.is_empty() {
            let entry_strs: Vec<String> = arch
                .entries
                .iter()
                .take(6)
                .map(|e| {
                    let mut flags = String::new();
                    if e.encrypted {
                        flags.push_str(",enc");
                    }
                    if e.crc32_invertible_hint {
                        flags.push_str(",crc32-inv");
                    }
                    format!("{}({}B,crc={}{flags})", e.name, e.size, e.crc32_hex)
                })
                .collect();
            parts.push(format!("entries=[{}]", join_capped(&entry_strs, 6)));
        }
        summary_lines.push(format!("- Archive `{}`: {}", arch.path, parts.join(" | ")));
    }
    for media in report.media.iter().take(4) {
        let mut parts = vec![media.format.clone()];
        if let (Some(w), Some(h)) = (media.width, media.height) {
            parts.push(format!("{w}x{h}"));
        }
        if media.trailing_bytes > 0 {
            parts.push(format!("trailing={} B", media.trailing_bytes));
        }
        if !media.details.is_empty() {
            parts.push(format!("details=[{}]", join_capped(&media.details, 6)));
        }
        summary_lines.push(format!("- Media `{}`: {}", media.path, parts.join(" | ")));
    }
    for f in report.forensics.iter().take(4) {
        let mut parts = vec![f.kind.clone()];
        if f.size_bytes > 0 {
            parts.push(format_human_size(f.size_bytes));
        }
        if !f.details.is_empty() {
            parts.push(format!(
                "details=[{}]",
                join_capped_chars(&f.details, ", ", 140)
            ));
        }
        if !f.warnings.is_empty() {
            parts.push(format!(
                "warnings=[{}]",
                join_capped_chars(&f.warnings, ", ", 100)
            ));
        }
        summary_lines.push(format!("- Forensic `{}`: {}", f.path, parts.join(" | ")));
    }
    for ml in report.ml.iter().take(4) {
        let mut parts = vec![ml.kind.clone()];
        if ml.unsafe_pickle {
            parts.push(String::from(
                "**WARNING: unsafe_pickle (do NOT unpickle; inspect opcodes with pickletools)**",
            ));
        }
        if !ml.suspicious_callables.is_empty() {
            parts.push(format!(
                "callables=[{}]",
                join_capped_chars(&ml.suspicious_callables, ", ", 120)
            ));
        }
        if !ml.details.is_empty() {
            parts.push(format!(
                "details=[{}]",
                join_capped_chars(&ml.details, ", ", 140)
            ));
        }
        if !ml.warnings.is_empty() {
            parts.push(format!(
                "warnings=[{}]",
                join_capped_chars(&ml.warnings, ", ", 100)
            ));
        }
        summary_lines.push(format!("- ML `{}`: {}", ml.path, parts.join(" | ")));
    }
    if let Some(bc) = &report.blockchain {
        let mut parts = Vec::new();
        if !bc.frameworks.is_empty() {
            parts.push(format!(
                "frameworks=[{}]",
                join_capped_chars(&bc.frameworks, ", ", 100)
            ));
        }
        if !bc.languages.is_empty() {
            parts.push(format!(
                "langs=[{}]",
                join_capped_chars(&bc.languages, ", ", 80)
            ));
        }
        if !bc.contracts.is_empty() {
            parts.push(format!(
                "contracts=[{}]",
                join_capped_chars(&bc.contracts, ", ", 120)
            ));
        }
        if !bc.pragma_versions.is_empty() {
            parts.push(format!(
                "pragma=[{}]",
                join_capped_chars(&bc.pragma_versions, ", ", 80)
            ));
        }
        if !bc.patterns.is_empty() {
            parts.push(format!(
                "patterns=[{}]",
                join_capped_chars(&bc.patterns, ", ", 140)
            ));
        }
        if !bc.selectors.is_empty() {
            parts.push(format!(
                "selectors=[{}]",
                join_capped_chars(&bc.selectors, ", ", 120)
            ));
        }
        if !bc.details.is_empty() {
            parts.push(format!(
                "details=[{}]",
                join_capped_chars(&bc.details, ", ", 120)
            ));
        }
        if !parts.is_empty() {
            summary_lines.push(format!("- Blockchain: {}", parts.join(" | ")));
        }
    }
    if let Some(crypto) = &report.crypto {
        let mut parts = Vec::new();
        if !crypto.primitives.is_empty() {
            parts.push(format!("primitives=[{}]", join_capped(&crypto.primitives, 8)));
        }
        if !crypto.libraries.is_empty() {
            parts.push(format!("libs=[{}]", join_capped(&crypto.libraries, 6)));
        }
        if !crypto.parameters_detected.is_empty() {
            parts.push(format!(
                "params=[{}]",
                join_capped(&crypto.parameters_detected, 8)
            ));
        }
        if !crypto.sage_or_math_files.is_empty() {
            parts.push(format!(
                "math_files=[{}]",
                join_capped(&crypto.sage_or_math_files, 6)
            ));
        }
        if !parts.is_empty() {
            summary_lines.push(format!("- Crypto: {}", parts.join(" | ")));
        }
    }
    if !report.detected_mime_types.is_empty() {
        summary_lines.push(format!(
            "- MIME types: {}",
            join_capped_chars(&report.detected_mime_types, ", ", 160)
        ));
    }

    let mut summary = String::new();
    for line in summary_lines {
        let add = line
            .chars()
            .count()
            .saturating_add(usize::from(!summary.is_empty()));
        if summary.chars().count().saturating_add(add) > MAX_TRIAGE_SUMMARY_CHARS {
            break;
        }
        if !summary.is_empty() {
            summary.push('\n');
        }
        summary.push_str(&line);
    }

    (binary_path, elf_mitigations, summary)
}

fn merge_json_patch(base: &Value, patch: &Value) -> Value {
    match (base, patch) {
        (Value::Object(base_map), Value::Object(patch_map)) => {
            let mut merged = base_map.clone();
            for (key, patch_val) in patch_map {
                if patch_val.is_null() {
                    merged.remove(key);
                } else if let Some(existing) = merged.get(key)
                    && existing.is_object()
                    && patch_val.is_object()
                {
                    let nested = merge_json_patch(existing, patch_val);
                    merged.insert(key.clone(), nested);
                } else {
                    merged.insert(key.clone(), patch_val.clone());
                }
            }
            Value::Object(merged)
        }
        (_, other) => other.clone(),
    }
}

pub fn normalize_spec_for_kind(
    kind: VerifierKind,
    policy: PolicyMode,
    spec: &Value,
) -> CtfResult<Value> {
    if !spec.is_object() {
        return Err(CtfError::validation(
            "spec",
            "stage spec must be a JSON object",
        ));
    }
    let policy_str = match policy {
        PolicyMode::TruthfulQuarantine => "truthful_quarantine",
        PolicyMode::StrictMathOnly => "strict_math_only",
    };
    let compat_plan_val = json!({
        "schema_version": ESCALATE_SCHEMA_VERSION,
        "plan_id": "spec-patch-normalize",
        "policy": policy_str,
        "stages": [
            {
                "stage_id": "stage_patch",
                "label": "stage_patch",
                "depends_on": [],
                "produces": [],
                "consumes": [],
                "isolated_dispatch": false,
                "task": {
                    "id": "stage_patch",
                    "kind": kind.as_str(),
                    "policy": policy_str,
                    "description": "normalize patched stage spec",
                    "spec": spec
                }
            }
        ]
    });
    let normalized_plan = StagePlan::from_value_compat(&compat_plan_val)?;
    normalized_plan
        .stages
        .into_iter()
        .next()
        .map(|s| s.task.spec)
        .ok_or_else(|| {
            CtfError::validation(
                "spec",
                "compat normalization produced no stage specification",
            )
        })
}

pub fn merge_spec_patch_for_kind(
    kind: VerifierKind,
    existing_spec: &Value,
    patch: &Value,
) -> CtfResult<Value> {
    if !patch.is_object() {
        return Err(CtfError::validation(
            "spec_patch",
            "spec patch must be a JSON object",
        ));
    }
    let merged = if existing_spec.is_object() {
        merge_json_patch(existing_spec, patch)
    } else {
        merge_json_patch(&json!({}), patch)
    };
    normalize_spec_for_kind(kind, PolicyMode::TruthfulQuarantine, &merged)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StageNodePatch {
    pub label: Option<String>,
    pub description: Option<String>,
    pub depends_on: Option<Vec<String>>,
    pub produces: Option<Vec<String>>,
    pub consumes: Option<Vec<String>>,
    pub verifier_kind: Option<VerifierKind>,
    pub spec_patch: Option<Value>,
    pub isolated_dispatch: Option<bool>,
}

fn dedup_trimmed_strings(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

pub fn apply_stage_node_patch(
    plan: &mut StagePlan,
    stage_id: &str,
    patch: &StageNodePatch,
) -> CtfResult<()> {
    let mut candidate = plan.clone();
    let policy = candidate.policy;
    let node = candidate
        .stages
        .iter_mut()
        .find(|s| s.stage_id == stage_id)
        .ok_or_else(|| {
            CtfError::validation("stage_id", format!("unknown stage `{stage_id}` in plan"))
        })?;

    let prev_kind = node.task.kind;
    let target_kind = patch.verifier_kind.unwrap_or(prev_kind);
    let kind_changed = target_kind != prev_kind;
    node.task.kind = target_kind;

    if let Some(ref sp) = patch.spec_patch {
        let empty_obj = json!({});
        let base_spec = if kind_changed {
            &empty_obj
        } else {
            &node.task.spec
        };
        let merged = merge_spec_patch_for_kind(target_kind, base_spec, sp)?;
        node.task.spec = normalize_spec_for_kind(target_kind, policy, &merged)?;
    } else if kind_changed {
        node.task.spec = normalize_spec_for_kind(target_kind, policy, &node.task.spec)?;
    }

    if let Some(ref label) = patch.label {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            node.label = trimmed.to_owned();
        }
    }
    if let Some(ref description) = patch.description {
        let trimmed = description.trim();
        if !trimmed.is_empty() {
            node.task.description = Some(trimmed.to_owned());
        }
    }
    if let Some(ref deps) = patch.depends_on {
        node.depends_on = dedup_trimmed_strings(deps);
    }
    if let Some(ref prods) = patch.produces {
        node.produces = dedup_trimmed_strings(prods);
    }
    if let Some(ref cons) = patch.consumes {
        node.consumes = dedup_trimmed_strings(cons);
    }
    if let Some(isolated) = patch.isolated_dispatch {
        node.isolated_dispatch = isolated;
    }

    let dag = candidate.validate_dag();
    if !dag.valid {
        return Err(CtfError::validation(
            "stage_plan.depends_on",
            format!("patched stage plan has invalid DAG: {}", dag.errors.join("; ")),
        ));
    }

    *plan = candidate;
    Ok(())
}

pub fn patch_stage_depends_on(
    plan: &mut StagePlan,
    stage_id: &str,
    depends_on: Vec<String>,
) -> CtfResult<()> {
    apply_stage_node_patch(
        plan,
        stage_id,
        &StageNodePatch {
            depends_on: Some(depends_on),
            ..StageNodePatch::default()
        },
    )
}
