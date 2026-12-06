use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufReader, Read};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;

use ctf_core::category::CategoryRegistry;
use ctf_core::models::BinaryFormat;
use flate2::read::MultiGzDecoder;
use zip::ZipArchive;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPreAnalysis, ObservedWorkspace, PreAnalysisInput, build_search_corpus,
    has_live_target_endpoint, is_forbidden_rel_path, merge_toolchain_partition, push_unique,
};

const MAX_ZIP_ARCHIVE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TAR_ARCHIVE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HARD_MAX_BYTES_PER_ENTRY: usize = 16 * 1024;
const MAX_ARCHIVE_MEMBERS_SCANNED: usize = 512;
const MAX_TAR_STREAM_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZIP_COMPRESSION_RATIO: u64 = 100;
const MAX_MAGIC_INSPECT_FILES: usize = 32;

const SPECIALIZED_CANONICAL_CATEGORIES: &[&str] = &[
    "crypto",
    "web",
    "pwn",
    "reverse",
    "forensics",
    "blockchain",
    "hardware",
    "ai",
    "osint",
];

const OUT_OF_TAXONOMY_LABEL_TOKENS: &[&str] = &[
    "cloud",
    "iac",
    "devops",
    "kubernetes",
    "k8s",
    "mobile",
    "android",
    "ios",
    "game",
    "gaming",
    "gamehacking",
    "quantum",
    "radio",
    "bio",
    "bioinformatics",
    "jail",
    "pyjail",
    "fullpwn",
    "pentest",
    "boot2root",
    "uncategorized",
    "telemetry",
    "dsp",
    "signal",
    "sdr",
    "satellite",
    "ics",
    "scada",
    "audio",
    "graphics",
    "esolang",
    "formal",
    "emulation",
    "automotive",
    "canbus",
    "firmware",
    "embedded",
    "iot",
    "router",
    "bootloader",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTextEntry {
    pub member_path: String,
    pub original_size: u64,
    pub content: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchivePeekSummary {
    pub all_member_paths: Vec<String>,
    pub text_entries: Vec<ArchiveTextEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeekArchiveKind {
    Zip,
    Tar,
    TarGz,
}

struct ZipCandidate {
    priority: u8,
    idx: usize,
    member_path: String,
    original_size: u64,
}

struct StreamLimitReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> StreamLimitReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for StreamLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "archive stream exceeded safety limit",
                ));
            }
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(slice) = buf.get_mut(..max_read) else {
            return Ok(0);
        };
        let n = self.inner.read(slice)?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

pub(super) fn is_peekable_archive_path(path: &str) -> bool {
    detect_peek_archive_kind(path).is_some()
}

fn detect_peek_archive_kind(path: &str) -> Option<PeekArchiveKind> {
    let low = path.to_ascii_lowercase();
    if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        Some(PeekArchiveKind::TarGz)
    } else if low.ends_with(".tar") {
        Some(PeekArchiveKind::Tar)
    } else if low.ends_with(".zip")
        || low.ends_with(".apk")
        || low.ends_with(".ipa")
        || low.ends_with(".aar")
        || low.ends_with(".love")
        || low.ends_with(".jar")
        || low.ends_with(".whl")
    {
        Some(PeekArchiveKind::Zip)
    } else {
        None
    }
}

fn is_known_binary_ext(member_path: &str) -> bool {
    const BINARY_EXTS: &[&str] = &[
        ".dex",
        ".so",
        ".elf",
        ".exe",
        ".dll",
        ".dylib",
        ".o",
        ".a",
        ".class",
        ".pyc",
        ".pyo",
        ".wasm",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".ico",
        ".tiff",
        ".wav",
        ".mp3",
        ".flac",
        ".ogg",
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".pdf",
        ".pcap",
        ".pcapng",
        ".cap",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".onnx",
        ".safetensors",
        ".pt",
        ".pth",
        ".gguf",
        ".tflite",
        ".ckpt",
        ".vmem",
        ".dmp",
        ".vmdk",
        ".e01",
        ".iso",
        ".img",
        ".squashfs",
        ".sqsh",
        ".ubi",
        ".ubifs",
        ".jffs2",
        ".cramfs",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".zip",
        ".gz",
        ".xz",
        ".bz2",
        ".7z",
        ".rar",
        ".zst",
    ];
    let low = member_path.to_ascii_lowercase();
    BINARY_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn is_known_text_or_config_ext(rel: &str) -> bool {
    const TEXT_EXTS: &[&str] = &[
        ".py", ".sage", ".sol", ".vy", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".js",
        ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".rb", ".pl", ".java", ".kt", ".sh",
        ".bash", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".xml", ".html", ".htm",
        ".css", ".csv", ".sql", ".log", ".ini", ".cfg", ".conf", ".proto", ".tf", ".tfvars",
        ".v", ".sv", ".vhd", ".vhdl", ".qasm", ".smt2", ".asm", ".s", ".move", ".cairo",
        ".dbc", ".asc", ".trc", ".urdf", ".sdf",
        ".lock", ".gitignore", ".dockerignore",
    ];
    let low = rel.replace('\\', "/").to_ascii_lowercase();
    let name = low.rsplit('/').next().unwrap_or(low.as_str());
    if matches!(
        name,
        "dockerfile" | "makefile" | "readme" | "license" | "procfile" | "vagrantfile"
    ) {
        return true;
    }
    TEXT_EXTS.iter().any(|ext| name.ends_with(ext))
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':')
}

fn is_forbidden_archive_member(normalized_path: &str) -> bool {
    for seg in normalized_path.split('/') {
        let seg_low = seg.to_ascii_lowercase();
        if matches!(seg_low.as_str(), "node_modules" | ".git") {
            return true;
        }
    }
    let file_name = normalized_path
        .rsplit('/')
        .next()
        .unwrap_or(normalized_path);
    let low = file_name.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "flag.txt"
            | "metadata.json"
            | "worker-report.json"
            | "submit_history.json"
            | ".env"
            | "cookies.json"
            | "secrets.vault"
            | "vault.key"
            | "bridge.token"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
    ) {
        return true;
    }
    if low.starts_with("workspace.db") {
        return true;
    }
    if low.starts_with("cookie") && low.ends_with(".txt") {
        return true;
    }
    false
}

fn sanitize_member_path(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let norm = raw.replace('\\', "/");
    if norm.starts_with('/') || has_windows_drive_prefix(&norm) {
        return None;
    }
    let mut trimmed = norm.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return None;
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || has_windows_drive_prefix(seg) {
            return None;
        }
    }
    if is_forbidden_archive_member(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn member_priority(member_path: &str) -> u8 {
    let low = member_path.to_ascii_lowercase();
    let file_name = low.rsplit('/').next().unwrap_or(low.as_str());
    if file_name.ends_with(".min.js")
        || file_name.ends_with(".min.css")
        || file_name.ends_with(".bundle.js")
        || file_name.ends_with(".map")
        || file_name.ends_with(".lock")
    {
        return 3;
    }
    if matches!(
        file_name,
        "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | "readme"
            | "readme.md"
            | "readme.txt"
            | "makefile"
            | "foundry.toml"
            | "cargo.toml"
            | "package.json"
            | "requirements.txt"
            | "pyproject.toml"
            | "go.mod"
            | "androidmanifest.xml"
            | "kubeconfig"
    ) {
        return 0;
    }
    const HIGH_SIGNAL_EXTS: &[&str] = &[
        ".py", ".sage", ".sol", ".vy", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".js",
        ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".rb", ".pl", ".java", ".kt", ".cs", ".sh",
        ".bash", ".asm", ".s", ".v", ".sv", ".vhd", ".vhdl", ".wat", ".proto", ".tf", ".tfvars",
        ".qasm", ".smt2", ".lean", ".coq", ".bf", ".b98", ".sql", ".graphql", ".gql", ".html",
        ".htm", ".jinja", ".jinja2", ".ejs", ".pug", ".twig", ".hbs", ".dbc", ".asc", ".trc",
        ".urdf", ".sdf",
    ];
    if HIGH_SIGNAL_EXTS.iter().any(|ext| file_name.ends_with(ext)) {
        return 0;
    }
    const MEDIUM_SIGNAL_EXTS: &[&str] = &[
        ".yml", ".yaml", ".toml", ".json", ".xml", ".ini", ".cfg", ".conf", ".md", ".txt",
        ".plist", ".smali", ".csv", ".eml",
    ];
    if MEDIUM_SIGNAL_EXTS
        .iter()
        .any(|ext| file_name.ends_with(ext))
    {
        return 1;
    }
    2
}

fn is_zip_bomb_entry(uncompressed: u64, compressed: u64) -> bool {
    if uncompressed <= 64 * 1024 {
        return false;
    }
    if compressed == 0 {
        return true;
    }
    uncompressed / compressed > MAX_ZIP_COMPRESSION_RATIO
}

fn decode_bounded_utf8(buf: &[u8]) -> Option<String> {
    if buf.is_empty() || buf.contains(&0u8) {
        return None;
    }
    let text = match std::str::from_utf8(buf) {
        Ok(s) => s.to_owned(),
        Err(err) if err.error_len().is_none() => buf
            .get(..err.valid_up_to())
            .and_then(|s| std::str::from_utf8(s).ok())
            .map(str::to_owned)?,
        Err(_) => return None,
    };
    if text.trim().is_empty() {
        return None;
    }
    Some(text)
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("").to_owned()
}

pub fn peek_archive_summary(
    archive_path: &Path,
    max_entries: usize,
    max_bytes_per_entry: usize,
    max_total_bytes: usize,
) -> ArchivePeekSummary {
    let Ok(meta) = std::fs::symlink_metadata(archive_path) else {
        return ArchivePeekSummary::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return ArchivePeekSummary::default();
    }
    let Some(file_name) = archive_path.file_name().and_then(OsStr::to_str) else {
        return ArchivePeekSummary::default();
    };
    let Some(kind) = detect_peek_archive_kind(file_name) else {
        return ArchivePeekSummary::default();
    };
    let max_archive_bytes = match kind {
        PeekArchiveKind::Zip => MAX_ZIP_ARCHIVE_FILE_BYTES,
        PeekArchiveKind::Tar | PeekArchiveKind::TarGz => MAX_TAR_ARCHIVE_FILE_BYTES,
    };
    if meta.len() > max_archive_bytes {
        return ArchivePeekSummary::default();
    }
    let per_entry_cap = max_bytes_per_entry
        .min(HARD_MAX_BYTES_PER_ENTRY)
        .min(max_total_bytes);
    let Ok(file) = File::open(archive_path) else {
        return ArchivePeekSummary::default();
    };

    panic::catch_unwind(AssertUnwindSafe(|| match kind {
        PeekArchiveKind::Zip => {
            peek_zip_summary(file, max_entries, per_entry_cap, max_total_bytes)
        }
        PeekArchiveKind::Tar => peek_tar_summary(
            BufReader::with_capacity(32 * 1024, file),
            max_entries,
            per_entry_cap,
            max_total_bytes,
        ),
        PeekArchiveKind::TarGz => peek_tar_summary(
            MultiGzDecoder::new(BufReader::with_capacity(32 * 1024, file)),
            max_entries,
            per_entry_cap,
            max_total_bytes,
        ),
    }))
    .unwrap_or_default()
}

pub fn peek_archive_text_entries(
    archive_path: &Path,
    max_entries: usize,
    max_bytes_per_entry: usize,
    max_total_bytes: usize,
) -> Vec<ArchiveTextEntry> {
    if max_entries == 0 || max_bytes_per_entry == 0 || max_total_bytes == 0 {
        return Vec::new();
    }
    peek_archive_summary(archive_path, max_entries, max_bytes_per_entry, max_total_bytes)
        .text_entries
}

fn peek_zip_summary(
    file: File,
    max_entries: usize,
    per_entry_cap: usize,
    max_total_bytes: usize,
) -> ArchivePeekSummary {
    let Ok(mut archive) = ZipArchive::new(BufReader::with_capacity(32 * 1024, file)) else {
        return ArchivePeekSummary::default();
    };
    let scan_limit = archive.len().min(MAX_ARCHIVE_MEMBERS_SCANNED);
    let mut all_member_paths: Vec<String> = Vec::new();
    let mut seen_members: BTreeSet<String> = BTreeSet::new();
    let mut candidates: Vec<ZipCandidate> = Vec::new();

    for idx in 0..scan_limit {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if !entry.is_file() || entry.is_symlink() {
            continue;
        }
        let Ok(raw_name) = entry.name() else {
            continue;
        };
        if sanitize_member_path(raw_name.as_ref()).is_none() {
            continue;
        }
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        let Some(member_path) = sanitize_member_path(&enclosed.to_string_lossy()) else {
            continue;
        };
        if seen_members.insert(member_path.clone()) {
            all_member_paths.push(member_path.clone());
        }
        if max_entries == 0
            || per_entry_cap == 0
            || max_total_bytes == 0
            || is_known_binary_ext(&member_path)
        {
            continue;
        }
        let original_size = entry.size();
        let compressed_size = entry.compressed_size();
        if is_zip_bomb_entry(original_size, compressed_size) {
            continue;
        }
        let priority = member_priority(&member_path);
        candidates.push(ZipCandidate {
            priority,
            idx,
            member_path,
            original_size,
        });
    }

    candidates.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.member_path.cmp(&b.member_path))
    });

    let mut text_entries = Vec::new();
    let mut total_bytes = 0usize;

    for cand in candidates {
        if text_entries.len() >= max_entries || total_bytes >= max_total_bytes {
            break;
        }
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        let read_cap = per_entry_cap.min(remaining);
        if read_cap == 0 {
            break;
        }
        let Ok(mut entry) = archive.by_index(cand.idx) else {
            continue;
        };
        let mut buf = Vec::with_capacity(read_cap.min(8 * 1024));
        if entry
            .by_ref()
            .take(u64::try_from(read_cap).unwrap_or(16 * 1024))
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let Some(content) = decode_bounded_utf8(&buf) else {
            continue;
        };
        total_bytes = total_bytes.saturating_add(content.len());
        text_entries.push(ArchiveTextEntry {
            member_path: cand.member_path,
            original_size: cand.original_size,
            content,
        });
    }

    ArchivePeekSummary {
        all_member_paths,
        text_entries,
    }
}

fn peek_tar_summary<R: Read>(
    reader: R,
    max_entries: usize,
    per_entry_cap: usize,
    max_total_bytes: usize,
) -> ArchivePeekSummary {
    let bounded = StreamLimitReader::new(reader, MAX_TAR_STREAM_BYTES);
    let mut archive = tar::Archive::new(bounded);
    let Ok(entries) = archive.entries() else {
        return ArchivePeekSummary::default();
    };

    let candidate_cap = max_entries.saturating_mul(4).clamp(16, 64);
    let mut all_member_paths: Vec<String> = Vec::new();
    let mut seen_members: BTreeSet<String> = BTreeSet::new();
    let mut collected: Vec<(u8, ArchiveTextEntry)> = Vec::new();
    let mut high_priority_count = 0usize;

    for (headers_seen, entry_res) in entries.enumerate() {
        if headers_seen >= MAX_ARCHIVE_MEMBERS_SCANNED {
            break;
        }
        let Ok(mut entry) = entry_res else {
            break;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let original_size = entry.header().size().unwrap_or(0);
        let Ok(raw_path) = entry.path() else {
            continue;
        };
        let Some(member_path) = sanitize_member_path(&raw_path.to_string_lossy()) else {
            continue;
        };
        if seen_members.insert(member_path.clone()) {
            all_member_paths.push(member_path.clone());
        }
        if max_entries == 0
            || per_entry_cap == 0
            || max_total_bytes == 0
            || is_known_binary_ext(&member_path)
        {
            continue;
        }
        let priority = member_priority(&member_path);
        if priority >= 3 && high_priority_count >= max_entries {
            continue;
        }
        if collected.len() >= candidate_cap && priority >= 2 {
            continue;
        }
        let mut buf = Vec::with_capacity(per_entry_cap.min(8 * 1024));
        if entry
            .by_ref()
            .take(u64::try_from(per_entry_cap).unwrap_or(16 * 1024))
            .read_to_end(&mut buf)
            .is_err()
        {
            break;
        }
        let Some(content) = decode_bounded_utf8(&buf) else {
            continue;
        };
        if priority < 3 {
            high_priority_count = high_priority_count.saturating_add(1);
        }
        if collected.len() >= candidate_cap {
            if let Some(evict_idx) = collected
                .iter()
                .enumerate()
                .max_by_key(|(_, (p, _))| *p)
                .filter(|(_, (p, _))| *p > priority)
                .map(|(i, _)| i)
            {
                collected.swap_remove(evict_idx);
            } else {
                continue;
            }
        }
        collected.push((
            priority,
            ArchiveTextEntry {
                member_path,
                original_size,
                content,
            },
        ));
    }

    collected.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.member_path.cmp(&b.1.member_path))
    });

    let mut text_entries = Vec::new();
    let mut total_bytes = 0usize;

    for (_, mut item) in collected {
        if text_entries.len() >= max_entries || total_bytes >= max_total_bytes {
            break;
        }
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            break;
        }
        if item.content.len() > remaining {
            item.content = truncate_utf8_prefix(&item.content, remaining);
            if item.content.trim().is_empty() {
                continue;
            }
        }
        total_bytes = total_bytes.saturating_add(item.content.len());
        text_entries.push(item);
    }

    ArchivePeekSummary {
        all_member_paths,
        text_entries,
    }
}

pub(super) fn is_known_canonical_category(
    raw_category: &str,
    category_registry: &CategoryRegistry,
) -> bool {
    let trimmed = raw_category.trim().to_ascii_lowercase();
    if trimmed.is_empty() || matches!(trimmed.as_str(), "general" | "misc" | "miscellaneous") {
        return false;
    }
    if trimmed
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| OUT_OF_TAXONOMY_LABEL_TOKENS.contains(&tok))
    {
        return false;
    }
    let norm = category_registry.normalize_detailed(raw_category);
    if norm.has_unmatched_tokens {
        return false;
    }
    SPECIALIZED_CANONICAL_CATEGORIES.contains(&norm.def.key.as_str())
}

fn has_file_ext(files_lower: &[String], exts: &[&str]) -> bool {
    files_lower
        .iter()
        .any(|f| exts.iter().any(|ext| f.ends_with(ext)))
}

fn has_file_name_contains(files_lower: &[String], needles: &[&str]) -> bool {
    files_lower
        .iter()
        .any(|f| needles.iter().any(|needle| f.contains(needle)))
}

fn has_any_token(tokens: &BTreeSet<&str>, needles: &[&str]) -> bool {
    needles.iter().any(|needle| tokens.contains(needle))
}

fn is_non_http_tcp_endpoint(input: &PreAnalysisInput<'_>) -> bool {
    if !has_live_target_endpoint(input) {
        return false;
    }
    if let Some(conn) = input.challenge.connection_info.as_deref() {
        let low = conn.trim().to_ascii_lowercase();
        if !low.is_empty() && !low.starts_with("http://") && !low.starts_with("https://") {
            return true;
        }
    }
    input.literal_urls.iter().any(|u| {
        let low = u.trim().to_ascii_lowercase();
        low.starts_with("tcp://")
            || low.starts_with("ws://")
            || low.starts_with("wss://")
            || low.starts_with("grpc://")
            || low.starts_with("mqtt://")
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct BinaryMagicHits {
    native_exec: bool,
    wasm: bool,
    squashfs: bool,
}

fn sniff_binary_magic_headers(challenge_dir: &Path, literal_files: &[String]) -> BinaryMagicHits {
    let mut hits = BinaryMagicHits::default();
    let mut inspected = 0usize;
    for rel in literal_files {
        if inspected >= MAX_MAGIC_INSPECT_FILES {
            break;
        }
        if is_forbidden_rel_path(rel)
            || is_peekable_archive_path(rel)
            || is_known_text_or_config_ext(rel)
        {
            continue;
        }
        let full = challenge_dir.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 4 {
            continue;
        }
        let Ok(mut file) = File::open(&full) else {
            continue;
        };
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() {
            continue;
        }
        inspected = inspected.saturating_add(1);
        let is_elf = magic == [0x7f, b'E', b'L', b'F'];
        let is_pe = magic.get(..2) == Some(b"MZ");
        let is_macho = matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
        );
        if is_elf || is_pe || is_macho {
            hits.native_exec = true;
        } else if magic == [0x00, b'a', b's', b'm'] {
            hits.wasm = true;
        } else if matches!(&magic, b"hsqs" | b"sqsh" | b"shsq" | b"qshs") {
            hits.squashfs = true;
        }
        if hits.native_exec && hits.wasm && hits.squashfs {
            break;
        }
    }
    hits
}

fn is_url_terminator(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b')' | b']' | b'>' | b'"' | b'\'' | b'`' | b'|' | b'<'
    )
}

fn strip_http_urls_from_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut scan = 0usize;
    while scan < bytes.len() {
        let rest = line.get(scan..).unwrap_or("");
        let is_http = rest
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || rest
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if is_http {
            if let Some(prefix) = line.get(cursor..scan) {
                out.push_str(prefix);
            }
            out.push(' ');
            let mut end = scan;
            while let Some(&b) = bytes.get(end) {
                if is_url_terminator(b) {
                    break;
                }
                end = end.saturating_add(1);
            }
            cursor = end;
            scan = end;
        } else {
            let step = rest.chars().next().map_or(1, char::len_utf8);
            scan = scan.saturating_add(step);
        }
    }
    if let Some(tail) = line.get(cursor..) {
        out.push_str(tail);
    }
    out
}

fn strip_artifact_download_urls(raw: &str) -> String {
    let mut kept = Vec::new();
    let mut in_artifacts_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if low == "## artifacts"
            || low.starts_with("## artifacts ")
            || low == "### artifacts"
            || low.starts_with("### artifacts ")
        {
            in_artifacts_section = true;
            continue;
        }
        if in_artifacts_section {
            if trimmed.starts_with('#') {
                in_artifacts_section = false;
            } else {
                continue;
            }
        }
        kept.push(strip_http_urls_from_line(line));
    }
    kept.join("\n")
}

fn build_cloud_scan_corpus(
    input: &PreAnalysisInput<'_>,
    text_files: &[(String, String)],
) -> String {
    let mut corpus = String::new();
    corpus.push_str(&strip_artifact_download_urls(&input.challenge.name));
    corpus.push('\n');
    corpus.push_str(&strip_artifact_download_urls(&input.challenge.category));
    corpus.push('\n');
    corpus.push_str(&strip_artifact_download_urls(&input.challenge.description));
    corpus.push('\n');
    if let Some(ref conn) = input.challenge.connection_info {
        corpus.push_str(&strip_artifact_download_urls(conn));
        corpus.push('\n');
    }
    for hint in &input.challenge.hints {
        corpus.push_str(&strip_artifact_download_urls(hint));
        corpus.push('\n');
    }
    for rel in input.literal_files {
        corpus.push_str(rel);
        corpus.push('\n');
    }
    for (rel, content) in text_files {
        corpus.push_str(rel);
        corpus.push('\n');
        corpus.push_str(&strip_artifact_download_urls(content));
        corpus.push('\n');
    }
    corpus
}

struct DomainScanContext<'a> {
    observed_files_lower: &'a [String],
    lower: &'a str,
    word_tokens: &'a BTreeSet<&'a str>,
    cloud_lower: &'a str,
    cloud_tokens: &'a BTreeSet<&'a str>,
    raw_tokens: &'a BTreeSet<&'a str>,
    open_world_mode: bool,
    magic_hits: BinaryMagicHits,
    input: &'a PreAnalysisInput<'a>,
}

fn enrich_open_world_domains(
    pre: &mut CategoryPreAnalysis,
    ctx: &DomainScanContext<'_>,
    toolchain: &ToolchainInventory,
) -> bool {
    let mut fired = false;

    let has_explicit_iac_file = has_file_ext(ctx.observed_files_lower, &[".tf", ".tfvars"])
        || has_file_name_contains(ctx.observed_files_lower, &["kubeconfig"]);
    let has_any_iac_file = has_explicit_iac_file
        || has_file_ext(ctx.observed_files_lower, &[".yaml", ".yml"])
        || ctx.observed_files_lower.iter().any(|f| {
            let base = f.rsplit('/').next().unwrap_or(f.as_str());
            base == "dockerfile" || base.starts_with("dockerfile.") || base == "chart.yaml"
        });
    let has_compiled_elf = ctx.magic_hits.native_exec
        || has_file_ext(ctx.observed_files_lower, &[".elf", ".so", ".o"])
        || ctx.input.triage.is_some_and(|t| {
            t.binaries
                .iter()
                .any(|b| b.format == BinaryFormat::Elf)
        });
    let has_cloud_bucket_ctx = has_any_token(ctx.cloud_tokens, &["bucket"])
        && (has_any_token(
            ctx.cloud_tokens,
            &["s3", "gcs", "aws", "gcp", "azure", "iam", "cloudfront", "minio"],
        ) || ctx.cloud_lower.contains("s3://")
            || ctx.cloud_lower.contains("gs://")
            || ctx.cloud_lower.contains("amazonaws.com")
            || ctx.cloud_lower.contains("storage.googleapis.com"));
    let has_s3_signal = has_any_token(ctx.cloud_tokens, &["s3"])
        && (has_any_iac_file
            || !has_compiled_elf
            || has_any_token(
                ctx.cloud_tokens,
                &[
                    "bucket",
                    "iam",
                    "aws",
                    "policy",
                    "acl",
                    "presign",
                    "minio",
                    "cloudfront",
                ],
            )
            || ctx.cloud_lower.contains("s3://"));
    let has_cloud_iac = has_explicit_iac_file
        || has_cloud_bucket_ctx
        || has_s3_signal
        || has_any_token(
            ctx.cloud_tokens,
            &[
                "kubeconfig",
                "helm",
                "k8s",
                "kubernetes",
                "terraform",
                "iam",
                "rbac",
                "aws",
                "gcp",
                "azure",
                "cloudformation",
                "ansible",
            ],
        )
        || (ctx.open_world_mode
            && has_any_token(ctx.raw_tokens, &["cloud", "iac", "devops", "k8s"]));

    if has_cloud_iac {
        fired = true;
        push_unique(&mut pre.sub_archetypes, String::from("open_cloud_iac"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "jq", "curl", "openssl", "docker"],
            &["requests", "httpx", "pyjwt"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Cloud/IaC surface detected: audit IAM/RBAC permissions, Terraform/Helm/K8s manifests, storage bucket policies, and metadata/secret flows locally before any remote calls.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cloud & IaC Audit): parse Terraform/K8s/Helm/Ansible/IAM configs locally with Python/jq, map privilege boundaries and trust policies, and verify the exact access path.",
            ),
        );
    }

    let has_mobile_app = has_file_ext(
        ctx.observed_files_lower,
        &[".apk", ".aar", ".dex", ".smali", ".ipa", ".plist"],
    ) || has_file_name_contains(
        ctx.observed_files_lower,
        &["androidmanifest.xml", "libapp.so", "classes.dex"],
    ) || has_any_token(ctx.word_tokens, &["flutter", "cordova", "androidx"])
        || ctx.lower.contains("react-native")
        || ctx.lower.contains("androidmanifest.xml")
        || ctx.lower.contains("libapp.so")
        || (ctx.open_world_mode && has_any_token(ctx.raw_tokens, &["mobile", "android", "ios"]));

    if has_mobile_app {
        fired = true;
        push_unique(&mut pre.sub_archetypes, String::from("open_mobile_app"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3", "unzip", "jadx", "apktool", "javac", "javap", "strings", "file",
            ],
            &["pyelftools"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Mobile app surface detected: unpack APK/IPA safely, inspect AndroidManifest.xml/Info.plist, DEX/smali bytecode, and native JNI/Flutter libapp.so symbols statically first.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Mobile Package & Bytecode Analysis): inspect APK/IPA members, decompile DEX/Java via jadx/apktool or audit native/Flutter symbols, and reproduce validation logic locally.",
            ),
        );
    }

    let has_firmware_embedded = ctx.magic_hits.squashfs
        || has_file_ext(
            ctx.observed_files_lower,
            &[
                ".squashfs",
                ".sqsh",
                ".jffs2",
                ".ubifs",
                ".ubi",
                ".cramfs",
                ".romfs",
                ".cpio",
                ".uimage",
                ".fit",
                ".dtb",
            ],
        )
        || has_any_token(
            ctx.word_tokens,
            &[
                "squashfs",
                "unsquashfs",
                "jffs2",
                "ubifs",
                "uboot",
                "openwrt",
                "busybox",
                "initramfs",
                "buildroot",
            ],
        )
        || ctx.lower.contains("u-boot")
        || (ctx.open_world_mode
            && has_any_token(
                ctx.raw_tokens,
                &["firmware", "embedded", "iot", "router", "bootloader"],
            ));

    if has_firmware_embedded {
        fired = true;
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_firmware_embedded"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3",
                "binwalk",
                "unsquashfs",
                "file",
                "strings",
                "readelf",
                "objdump",
                "qemu-arm",
                "qemu-mips",
                "qemu-aarch64",
                "gdb-multiarch",
            ],
            &["pyelftools", "capstone"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Firmware/Embedded surface detected: unpack SquashFS/JFFS2/UBIFS/cpio images via binwalk/unsquashfs, identify target ISA/endianness, and emulate cross-arch user binaries cleanly via qemu-arm/mips/aarch64 + gdb-multiarch.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Firmware & Embedded Image Analysis): carve/unpack rootfs via binwalk/unsquashfs, audit init scripts/web/CGI binaries and NVRAM configs, and verify logic via cross-arch QEMU emulation.",
            ),
        );
    }

    let has_game_wasm_emu = ctx.magic_hits.wasm
        || has_file_ext(
            ctx.observed_files_lower,
            &[
                ".wasm", ".wat", ".pck", ".godot", ".unity3d", ".love", ".nes", ".gb", ".gba",
                ".rom", ".sav", ".gltf", ".obj",
            ],
        )
        || has_any_token(
            ctx.word_tokens,
            &["pygame", "godot", "unity", "gameboy", "chip8"],
        )
        || (ctx.open_world_mode
            && has_any_token(
                ctx.raw_tokens,
                &["game", "gaming", "gamehacking", "graphics", "emulation"],
            ));

    if has_game_wasm_emu {
        fired = true;
        push_unique(&mut pre.sub_archetypes, String::from("open_game_wasm_emu"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3",
                "wasm2wat",
                "wasm-objdump",
                "file",
                "strings",
                "unzip",
            ],
            &["z3", "numpy", "pillow"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Game/WASM/Emulator surface detected: unpack PCK/Unity/ROM/save assets or disassemble WASM via wasm2wat/wasm-objdump, then model win conditions and state invariants deterministically.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Game, WASM & Emulator State Inversion): extract game scripts/assets/ROM logic (wasm2wat/Python), derive exact state or physics invariants, and verify winning inputs locally.",
            ),
        );
    }

    let has_signal_dsp_data = (ctx.open_world_mode
        || !matches!(pre.category.as_str(), "hardware" | "forensics"))
        && (has_file_ext(
            ctx.observed_files_lower,
            &[
                ".wav", ".flac", ".ogg", ".mp3", ".iq", ".cfile", ".parquet", ".fits", ".mat",
                ".hdf5",
            ],
        ) || has_any_token(
            ctx.word_tokens,
            &["spectrogram", "dtmf", "morse", "fsk", "psk", "sdr", "fft"],
        ) || (ctx.open_world_mode
            && has_any_token(
                ctx.raw_tokens,
                &[
                    "radio",
                    "signal",
                    "dsp",
                    "telemetry",
                    "sdr",
                    "satellite",
                    "audio",
                ],
            )));

    if has_signal_dsp_data {
        fired = true;
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_signal_dsp_data"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "sox", "ffmpeg", "file", "strings"],
            &["numpy", "scipy", "soundfile", "pillow"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Signal/DSP/Data surface detected: inspect sample rate, headers, FFT/spectrogram, or tabular/scientific schemas in bounded Python/NumPy slices without dumping raw sample arrays.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Signal, DSP & Scientific Data Extraction): parse audio/IQ/Parquet/FITS/MAT/HDF5 artifacts in Python (numpy/scipy), demodulate FSK/PSK/DTMF/Morse, or decode hidden channels deterministically.",
            ),
        );
    }

    let has_quantum_formal_core = has_file_ext(
        ctx.observed_files_lower,
        &[".qasm", ".smt2", ".lean", ".coq", ".bf", ".b98"],
    ) || has_any_token(ctx.word_tokens, &["qiskit", "cirq", "pennylane"])
        || (ctx.open_world_mode
            && has_any_token(ctx.raw_tokens, &["quantum", "formal", "esolang"]));
    let has_open_vm_terms = (ctx.open_world_mode || pre.category != "reverse")
        && (has_any_token(ctx.word_tokens, &["bytecode", "opcode"])
            || ctx.lower.contains("virtual machine"));

    if has_quantum_formal_core || has_open_vm_terms {
        fired = true;
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_quantum_formal_vm"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "file", "strings"],
            &["z3", "sympy", "numpy", "scipy", "networkx"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Quantum/Formal/VM surface detected: model unitary circuits (QASM/Qiskit/Cirq), SMT2/formal proofs, or custom VM/esolang opcodes analytically in Python/NumPy/Z3.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Quantum, Formal & Custom VM Modeling): simulate quantum gates, formal constraints, or VM opcodes in Python, invert exact states via linear algebra/SymPy/Z3, and prove forward parity.",
            ),
        );
    }

    let is_web_asset_path = |path: &str| -> bool {
        path.contains("/static/")
            || path.starts_with("static/")
            || path.contains("/public/")
            || path.starts_with("public/")
            || path.contains("/assets/")
            || path.starts_with("assets/")
            || path.contains("/images/")
            || path.contains("/img/")
            || path.contains("/icons/")
    };
    let has_non_web_image = pre.category != "web"
        && ctx.observed_files_lower.iter().any(|f| {
            !is_web_asset_path(f)
                && (f.ends_with(".png")
                    || f.ends_with(".jpg")
                    || f.ends_with(".jpeg")
                    || f.ends_with(".gif")
                    || f.ends_with(".bmp")
                    || f.ends_with(".webp")
                    || f.ends_with(".tiff"))
        });
    let has_document_media = (ctx.open_world_mode
        || !matches!(pre.category.as_str(), "forensics" | "osint" | "reverse"))
        && (has_file_ext(
            ctx.observed_files_lower,
            &[".pdf", ".docx", ".xlsx", ".pptx", ".mp4", ".mkv", ".eml", ".mbox"],
        ) || has_non_web_image);

    if has_document_media {
        fired = true;
        push_unique(&mut pre.sub_archetypes, String::from("open_document_media"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3",
                "exiftool",
                "pdftotext",
                "qpdf",
                "pdfinfo",
                "ffmpeg",
                "file",
                "strings",
                "unzip",
            ],
            &["pillow", "pypdf", "openpyxl", "python-docx", "exifread"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Document/Media surface detected: inspect EXIF/XMP metadata, PDF streams/incremental objects, Office XML zip members, SVG/EML payloads, and trailing bytes in one bounded pass.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Document & Media Inspection): extract embedded PDF/Office/SVG/email metadata and container layers directly from raw artifacts via Python/exiftool/qpdf.",
            ),
        );
    }

    let has_custom_protocol = has_file_ext(ctx.observed_files_lower, &[".proto", ".dbc", ".asc", ".trc"])
        || has_any_token(
            ctx.word_tokens,
            &[
                "grpc",
                "protobuf",
                "websocket",
                "mqtt",
                "modbus",
                "coap",
                "canbus",
                "dbc",
                "uds",
                "obd",
                "j1939",
                "can_id",
                "telemetry",
            ],
        )
        || (ctx.open_world_mode
            && has_any_token(ctx.raw_tokens, &["ics", "scada", "automotive", "canbus", "telemetry"]))
        || (ctx.open_world_mode && is_non_http_tcp_endpoint(ctx.input));

    if has_custom_protocol {
        fired = true;
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_custom_protocol"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3", "gcc", "clang", "protoc", "tshark", "nc", "socat", "openssl", "curl",
            ],
            &[
                "protobuf",
                "websockets",
                "aiohttp",
                "scapy",
                "numpy",
                "scipy",
                "numba",
                "pwntools",
            ],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world Custom Protocol/Network surface detected: map exact wire framing, schema (Protobuf/gRPC/CAN-DBC/UDS/WebSocket/MQTT/Modbus/TCP), and handshake transitions before scripting deterministic replay.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Custom Protocol & Wire Framing): decode schema/framing rules locally (zero-dep DBC regex+bit-unpacker or protoc/struct), verify handshake state transitions, and script deterministic remote interaction.",
            ),
        );
        if has_live_target_endpoint(ctx.input) {
            pre.verifier_hints.allow_network_execution = true;
        }
    }

    let sim_hits = [
        "throttle",
        "brake",
        "steering",
        "lap",
        "track",
        "waypoint",
        "curvature",
        "slip",
        "bicycle",
        "pid",
        "mpc",
        "dynamics",
        "kinematics",
        "actuator",
        "telemetry",
        "race",
        "chassis",
    ]
    .iter()
    .filter(|&&tok| has_any_token(ctx.word_tokens, &[tok]))
    .count();
    let has_cyber_physical_sim = has_file_ext(
        ctx.observed_files_lower,
        &[".dbc", ".urdf", ".sdf"],
    ) || sim_hits >= 3
        || (sim_hits >= 2
            && has_any_token(
                ctx.raw_tokens,
                &["automotive", "canbus", "telemetry", "game", "robotics", "control"],
            ));

    if has_cyber_physical_sim {
        fired = true;
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_cyber_physical_sim"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "gcc", "clang", "rustc"],
            &["numpy", "scipy", "numba"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Cyber-Physical / Control-Sim engine thresholds: for >=15 simulation rollouts compile a `gcc -O3 -march=native -shared -fPIC` ctypes C kernel (~19x faster than Python, 5.8x faster cold start than Numba); NEVER use NumPy for batch B<32 (26.7x slower than scalar Python) or L-BFGS-B on discontinuous lap penalties; derive an analytical friction-circle/curvature speed profile + low-dim (<=8p) Powell + closed-loop feedback with -5% grip safety margin; NEVER run heavy optimization loops inside final solve.py.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (System-ID, C-Kernel Surrogate & Robust Closed-Loop Control): (1) excite full plant envelope (power limit, coast-down, slalom, braking) and fit parameters via `scipy.optimize.least_squares` to exact parity; (2) compile surrogate rollout kernel with `gcc -O3` via `ctypes` (verify <=1e-12 parity); (3) start from analytical curvature/friction-circle speed profile + <=8-param robust Powell offline, then bake closed-loop constants into solve.py.",
            ),
        );
        if has_live_target_endpoint(ctx.input) {
            pre.verifier_hints.allow_network_execution = true;
        }
    }

    fired
}

fn enrich_cross_domains(
    pre: &mut CategoryPreAnalysis,
    ctx: &DomainScanContext<'_>,
    toolchain: &ToolchainInventory,
) -> bool {
    let mut fired = false;

    let cross_blockchain = pre.category != "blockchain"
        && (has_file_ext(ctx.observed_files_lower, &[".sol", ".vy", ".abi", ".move", ".cairo"])
            || has_file_name_contains(
                ctx.observed_files_lower,
                &["foundry.toml", "hardhat.config", "anchor.toml", "move.toml", "scarb.toml"],
            )
            || has_any_token(
                ctx.word_tokens,
                &["solidity", "foundry", "vyper", "eth_abi", "starknet", "solana"],
            )
            || (has_any_token(ctx.word_tokens, &["evm"])
                && has_any_token(
                    ctx.word_tokens,
                    &["ethereum", "web3", "keccak", "erc20", "erc721", "ethers", "rpc", "bytecode"],
                ))
            || ctx.lower.contains("pragma solidity")
            || ctx.lower.contains("abi.encode")
            || ctx.lower.contains("abi.decode")
            || (has_any_token(ctx.word_tokens, &["abi"])
                && has_any_token(
                    ctx.word_tokens,
                    &["ethereum", "web3", "erc20", "erc721", "solidity", "ethers"],
                )));

    if cross_blockchain {
        fired = true;
        let already_hybrid = pre
            .sub_archetypes
            .iter()
            .any(|a| a == "hybrid_blockchain");
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_blockchain"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["forge", "cast", "anvil", "solc", "curl"],
            &["web3", "eth_abi", "eth_account", "pycryptodome"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain blockchain/EVM surface detected: inspect Solidity/Vyper state variables, ABI encoding, storage layout, and win predicate (e.g. isSolved()) offline before RPC replay.",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Blockchain/EVM): audit smart-contract invariants, ABI/storage layout, and arithmetic rounding offline with Foundry or pure Python JSON-RPC + keccak.",
            ),
        );
        pre.verifier_hints.prefer_escalate_verify = true;
    }

    let cross_forensics = pre.category != "forensics"
        && (has_file_ext(
            ctx.observed_files_lower,
            &[".pcap", ".pcapng", ".cap", ".evtx", ".vmem", ".dmp", ".vmdk", ".e01"],
        ) || has_any_token(
            ctx.word_tokens,
            &["pcap", "pcapng", "wireshark", "volatility", "evtx"],
        ));

    if cross_forensics {
        fired = true;
        let already_hybrid = pre
            .sub_archetypes
            .iter()
            .any(|a| a == "hybrid_forensics");
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_forensics"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["tshark", "binwalk", "exiftool", "vol", "sqlite3"],
            &["scapy", "python-evtx"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain forensics artifact detected (PCAP/EVTX/memory/disk): batch header, stream, and timeline extraction into a single output-bounded Python/tshark pass.",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Forensics): reassemble PCAP streams or parse EVTX/memory/disk structures deterministically without dumping raw binary blobs.",
            ),
        );
    }

    let cross_hardware = pre.category != "hardware"
        && (has_file_ext(
            ctx.observed_files_lower,
            &[".v", ".sv", ".vhd", ".vhdl", ".vcd", ".sal"],
        ) || has_any_token(
            ctx.word_tokens,
            &["verilog", "iverilog", "yosys", "uart", "spi", "i2c", "jtag", "saleae"],
        ));

    if cross_hardware {
        fired = true;
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_hardware"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["iverilog", "vvp", "yosys", "binwalk"],
            &["numpy", "scipy", "z3"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Cross-domain hardware/HDL/bus surface detected: inspect Verilog/VCD waveforms or UART/SPI/I2C framing parameters (clock/baud, polarity, bit order) deterministically.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Hardware/Bus): simulate HDL modules (iverilog/vvp) or decode serial bus/logic captures cleanly in Python/Z3.",
            ),
        );
    }

    let cross_ai_ml = pre.category != "ai"
        && (has_file_ext(
            ctx.observed_files_lower,
            &[
                ".onnx",
                ".safetensors",
                ".pt",
                ".pth",
                ".gguf",
                ".tflite",
                ".ckpt",
            ],
        ) || has_any_token(
            ctx.word_tokens,
            &[
                "torch",
                "pytorch",
                "onnx",
                "onnxruntime",
                "safetensors",
                "gguf",
                "tensorflow",
            ],
        ));

    if cross_ai_ml {
        fired = true;
        let already_hybrid = pre.sub_archetypes.iter().any(|a| a == "hybrid_ai_ml");
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_ai_ml"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["python3", "file", "strings"],
            &["numpy", "scipy", "torch", "onnxruntime", "safetensors", "scikit-learn"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain AI/ML model surface detected: inspect tensor shapes, weights (load PyTorch safely with weights_only=True), and exact layer equations locally before optimization.",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain AI/ML): inspect model weights/graph analytically and verify local forward-pass parity on CPU.",
            ),
        );
    }

    let cross_web = pre.category != "web"
        && (has_any_token(
            ctx.word_tokens,
            &[
                "flask", "fastapi", "express", "django", "uvicorn", "gunicorn", "werkzeug",
                "jinja2",
            ],
        ) || ctx.lower.contains("@app.route")
            || ctx.lower.contains("app.get(")
            || ctx.lower.contains("app.post(")
            || (ctx.open_world_mode
                && has_file_ext(
                    ctx.observed_files_lower,
                    &[".html", ".htm", ".js", ".mjs", ".ts", ".jsx", ".tsx", ".php"],
                )));

    if cross_web {
        fired = true;
        let already_hybrid = pre.sub_archetypes.iter().any(|a| a == "hybrid_web");
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_web"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["curl", "sqlite3", "node"],
            &["requests", "httpx", "beautifulsoup4", "pyjwt"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain web surface detected: trace HTTP routes, templates, cookies/JWTs, and client/server parsing boundaries; read TARGET_URL from env when targeting live endpoints.",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Web): map routes, middleware, and auth/serialization boundaries in source and reproduce requests locally before remote replay.",
            ),
        );
        if has_live_target_endpoint(ctx.input) {
            pre.verifier_hints.allow_network_execution = true;
        }
    }

    let cross_crypto = pre.category != "crypto"
        && (has_file_ext(ctx.observed_files_lower, &[".sage"])
            || has_any_token(
                ctx.word_tokens,
                &[
                    "rsa",
                    "ecc",
                    "ecdsa",
                    "lwe",
                    "rlwe",
                    "ntru",
                    "aes",
                    "lfsr",
                    "prng",
                    "mt19937",
                    "coppersmith",
                    "sage",
                    "pycryptodome",
                ],
            )
            || ctx.lower.contains("from crypto.")
            || ctx.lower.contains("bytes_to_long"));

    if cross_crypto {
        fired = true;
        let already_hybrid = pre.sub_archetypes.iter().any(|a| a == "hybrid_crypto");
        push_unique(&mut pre.sub_archetypes, String::from("hybrid_crypto"));
        merge_toolchain_partition(
            pre,
            toolchain,
            &["sage", "flatter", "openssl"],
            &["pycryptodome", "z3", "sympy", "gmpy2"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain cryptography surface detected: extract exact modulus/curve/cipher/PRNG parameters and prove inversion deterministically via local witness checks (`ctf_stage_verify`).",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Crypto): recover exact algebraic/linear/lattice or cipher-mode inverse in Python/Sage and verify deterministic forward round-trip.",
            ),
        );
        pre.verifier_hints.prefer_escalate_verify = true;
    }

    let cross_native = !matches!(pre.category.as_str(), "pwn" | "reverse")
        && (ctx.input.triage.is_some_and(|t| !t.binaries.is_empty())
            || has_file_ext(
                ctx.observed_files_lower,
                &[".elf", ".exe", ".dll", ".so", ".dylib", ".macho", ".o"],
            )
            || has_any_token(ctx.word_tokens, &["elf", "macho", "objdump", "readelf", "gdb"])
            || ctx.lower.contains("mach-o")
            || ctx.magic_hits.native_exec);

    if cross_native {
        fired = true;
        let already_hybrid = pre
            .sub_archetypes
            .iter()
            .any(|a| a == "hybrid_native_binary");
        push_unique(
            &mut pre.sub_archetypes,
            String::from("hybrid_native_binary"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &["file", "readelf", "objdump", "nm", "strings", "gdb"],
            &["pwntools", "capstone", "pyelftools", "pefile"],
        );
        if !already_hybrid {
            push_unique(
                &mut pre.static_facts,
                String::from(
                    "Cross-domain native binary surface detected (ELF/PE/Mach-O): inspect headers, symbols, sections, and target validation functions with file/readelf/objdump/nm rather than blind execution.",
                ),
            );
        }
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (Cross-Domain Native Binary): inspect binary format, symbols, and targeted disassembly to extract exact logic or memory constraints.",
            ),
        );
    }

    fired
}

pub(super) fn enrich_open_world_and_cross_domains(
    pre: &mut CategoryPreAnalysis,
    raw_category: &str,
    open_world_mode: bool,
    input: &PreAnalysisInput<'_>,
    observed: &ObservedWorkspace,
    toolchain: &ToolchainInventory,
) {
    let corpus = build_search_corpus(input, &observed.text_files);
    let lower = corpus.to_ascii_lowercase();
    let word_tokens: BTreeSet<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    let cloud_corpus = build_cloud_scan_corpus(input, &observed.text_files);
    let cloud_lower = cloud_corpus.to_ascii_lowercase();
    let cloud_tokens: BTreeSet<&str> = cloud_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    let raw_low = raw_category.trim().to_ascii_lowercase();
    let raw_tokens: BTreeSet<&str> = raw_low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    let magic_hits = sniff_binary_magic_headers(input.challenge_dir, input.literal_files);

    let ctx = DomainScanContext {
        observed_files_lower: &observed.observed_files_lower,
        lower: &lower,
        word_tokens: &word_tokens,
        cloud_lower: &cloud_lower,
        cloud_tokens: &cloud_tokens,
        raw_tokens: &raw_tokens,
        open_world_mode,
        magic_hits,
        input,
    };

    let any_open_world_domain = enrich_open_world_domains(pre, &ctx, toolchain);
    let any_cross_domain = enrich_cross_domains(pre, &ctx, toolchain);

    let only_generic_archetypes = pre
        .sub_archetypes
        .iter()
        .all(|arch| matches!(arch.as_str(), "algorithmic_puzzle" | "remote_interactive"));
    if open_world_mode && !any_open_world_domain && !any_cross_domain && only_generic_archetypes {
        push_unique(
            &mut pre.sub_archetypes,
            String::from("open_world_first_principles"),
        );
        merge_toolchain_partition(
            pre,
            toolchain,
            &[
                "python3", "file", "strings", "jq", "unzip", "7z", "node", "openssl", "curl",
            ],
            &["z3", "sympy", "numpy", "scipy", "networkx", "requests"],
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Open-world zero-prior fallback: inspect magic bytes, container headers, formats, and readable text of every artifact in one bounded Python pass before choosing a solver strategy.",
            ),
        );
        push_unique(
            &mut pre.static_facts,
            String::from(
                "Probe installed local runtimes and libraries, establish the exact forward I/O acceptance predicate from observed artifacts, and verify subtasks deterministically via `ctf_stage_verify` (`local_command_witness`).",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (First-Principles Artifact & Format Discovery): identify exact magic bytes, headers, encodings, schemas, and installed local runtimes in one bounded inspection pass.",
            ),
        );
        push_unique(
            &mut pre.recommended_tracks,
            String::from(
                "Track (First-Principles Forward Predicate & Witness Verification): derive the exact forward I/O acceptance predicate from observed behavior and prove subtasks via `local_command_witness`.",
            ),
        );
        pre.verifier_hints.prefer_escalate_verify = true;
    }

    let trimmed_raw = raw_category.trim();
    if open_world_mode
        && !trimmed_raw.is_empty()
        && !trimmed_raw.eq_ignore_ascii_case("general")
    {
        pre.raw_category_label = trimmed_raw.to_owned();
        push_unique(
            &mut pre.static_facts,
            format!(
                "Open-world adaptive mode active for domain label '{trimmed_raw}': prioritize observed artifact structure, protocols, and executable proofs over fixed category assumptions."
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::{Cursor, Write};

    use ctf_core::category::CategoryRegistry;
    use ctf_core::error::CtfResult;
    use ctf_core::models::{Challenge, ChallengeId};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::tempdir;

    use super::{is_known_canonical_category, peek_archive_summary, peek_archive_text_entries};
    use crate::strategy::toolchain::{PROBED_BINARIES, PROBED_PYTHON_MODULES};
    use crate::strategy::{CategoryStrategyRegistry, PreAnalysisInput, ToolchainInventory};

    fn make_test_challenge(id: &str, name: &str, cat: &str, desc: &str) -> Challenge {
        Challenge {
            id: ChallengeId::from(id),
            name: name.to_owned(),
            category: cat.to_owned(),
            canonical_category: cat.to_owned(),
            points: 200,
            description: desc.to_owned(),
            ..Challenge::default()
        }
    }

    #[test]
    fn peek_archive_text_entries_filters_traversal_cheats_and_binary_for_targz_and_zip()
    -> CtfResult<()> {
        let dir = tempdir()?;

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);

            let mut traversal_hdr = tar::Header::new_gnu();
            let bad_name = b"../evil.py";
            if let Some(slot) = traversal_hdr.as_mut_bytes().get_mut(..bad_name.len()) {
                slot.copy_from_slice(bad_name);
            }
            let evil_body = b"print('escaped')";
            traversal_hdr.set_entry_type(tar::EntryType::Regular);
            traversal_hdr.set_size(evil_body.len() as u64);
            traversal_hdr.set_mode(0o644);
            traversal_hdr.set_cksum();
            builder.append(&traversal_hdr, evil_body.as_slice())?;

            let mut append_file = |name: &str, body: &[u8]| -> std::io::Result<()> {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, body)
            };

            append_file("flag.txt", b"CTF{never_leak_flag}")?;
            append_file("nested/metadata.json", b"{\"secret\":true}")?;
            append_file("node_modules/pkg/index.js", b"module.exports = 1;")?;
            append_file(".git/config", b"[core]")?;
            append_file("bin/blob.bin", b"\x7fELF\x00\x01\x02binary")?;
            append_file("static/vendor.min.js", b"var a=1;var b=2;")?;
            append_file(
                "src/chall.py",
                b"from Crypto.Util.number import bytes_to_long\ne = 3\n",
            )?;
            builder.finish()?;
        }
        let tar_path = dir.path().join("plain.tar");
        fs::write(&tar_path, &tar_buf)?;
        let tar_entries = peek_archive_text_entries(&tar_path, 8, 4096, 16 * 1024);
        assert_eq!(tar_entries.len(), 2);
        assert_eq!(
            tar_entries.first().map(|e| e.member_path.as_str()),
            Some("src/chall.py")
        );

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf)?;
        let tgz_path = dir.path().join("handout.tar.gz");
        fs::write(&tgz_path, gz.finish()?)?;

        let tgz_entries = peek_archive_text_entries(&tgz_path, 8, 4096, 16 * 1024);
        assert_eq!(tgz_entries.len(), 2);
        assert_eq!(
            tgz_entries.first().map(|e| e.member_path.as_str()),
            Some("src/chall.py")
        );
        assert!(tgz_entries.iter().all(|e| {
            !e.member_path.contains("..")
                && !e.member_path.contains("flag.txt")
                && !e.member_path.contains("metadata.json")
                && !e.member_path.contains("node_modules")
                && !e.member_path.contains(".git")
                && !e.member_path.contains("blob.bin")
        }));

        let capped = peek_archive_text_entries(&tgz_path, 8, 12, 20);
        let total_len: usize = capped.iter().map(|e| e.content.len()).sum();
        assert!(total_len <= 20);
        assert!(capped.iter().all(|e| e.content.len() <= 12));

        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("../../escape.txt", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"escape")?;
            zw.start_file("flag.txt", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"CTF{never_leak_zip_flag}")?;
            zw.start_file("sub/.env", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"API_KEY=secret")?;
            zw.start_file("raw.bin", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"PNG\x00\x00\x01\x02")?;
            zw.start_file("bundle.min.js", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"console.log(1);")?;
            zw.start_file("app/server.py", opts)
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
            zw.write_all(b"from flask import Flask\napp = Flask(__name__)\n")?;
            zw.finish()
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
        }
        let zip_path = dir.path().join("web.zip");
        fs::write(&zip_path, zip_buf.into_inner())?;

        let zip_entries = peek_archive_text_entries(&zip_path, 1, 4096, 16 * 1024);
        assert_eq!(zip_entries.len(), 1);
        assert_eq!(
            zip_entries.first().map(|e| e.member_path.as_str()),
            Some("app/server.py")
        );

        for ext in ["apk", "jar", "whl"] {
            let pkg_path = dir.path().join(format!("sample.{ext}"));
            fs::copy(&zip_path, &pkg_path)?;
            let pkg_entries = peek_archive_text_entries(&pkg_path, 1, 4096, 16 * 1024);
            assert_eq!(pkg_entries.len(), 1);
            assert_eq!(
                pkg_entries.first().map(|e| e.member_path.as_str()),
                Some("app/server.py")
            );
        }

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.zip");
            std::os::unix::fs::symlink(&zip_path, &link_path)?;
            assert!(peek_archive_text_entries(&link_path, 4, 4096, 16 * 1024).is_empty());
        }

        let corrupt_path = dir.path().join("broken.zip");
        fs::write(&corrupt_path, b"PK\x03\x04truncated_corrupt_data")?;
        assert!(peek_archive_text_entries(&corrupt_path, 4, 1024, 4096).is_empty());

        Ok(())
    }

    #[test]
    fn out_of_taxonomy_labels_enable_open_world_mode_and_domains_or_first_principles()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let cat_reg = CategoryRegistry::with_builtins();
        for known in [
            "crypto",
            "web",
            "pwn",
            "reverse",
            "forensics",
            "blockchain",
            "hardware",
            "ai",
            "osint",
        ] {
            assert!(
                is_known_canonical_category(known, &cat_reg),
                "expected canonical specialized category `{known}`"
            );
        }
        for novel in [
            "",
            "general",
            "misc",
            "cloud",
            "mobile",
            "game",
            "quantum",
            "radio",
            "bio",
            "jail",
            "fullpwn",
            "pentest",
            "uncategorized",
            "unknown-alien-domain",
            "telemetry-dsp",
            "quantum-crypto",
            "cloud-web",
            "game-rev",
            "bio-signal",
        ] {
            assert!(
                !is_known_canonical_category(novel, &cat_reg),
                "expected open-world mode for label `{novel}`"
            );
        }

        let reg = CategoryStrategyRegistry::builtin();
        let tools = ToolchainInventory::from_sets(
            &["python3", "jq", "jadx", "wasm2wat", "file", "strings"],
            &["z3", "numpy", "sympy", "requests"],
        );

        let cases = [
            ("cloud", "Terraform IAM policy", "main.tf", "open_cloud_iac"),
            (
                "mobile",
                "Inspect Flutter Android app",
                "app.apk",
                "open_mobile_app",
            ),
            (
                "quantum",
                "Invert Qiskit circuit",
                "circuit.qasm",
                "open_quantum_formal_vm",
            ),
            (
                "game",
                "Reverse Godot WASM level",
                "level.wasm",
                "open_game_wasm_emu",
            ),
            (
                "unknown-alien-domain",
                "Decode unfamiliar artifact",
                "mystery.xyz",
                "open_world_first_principles",
            ),
        ];

        for (label, desc, file_name, expected_arch) in cases {
            let ch = make_test_challenge(label, "Case", label, desc);
            let files = [file_name.to_owned()];
            let pre = reg.pre_analyze_with_toolchain(
                label,
                &PreAnalysisInput {
                    challenge: &ch,
                    triage: None,
                    challenge_dir: dir.path(),
                    literal_files: &files,
                    literal_urls: &[],
                },
                &tools,
            );
            assert!(pre.open_world_mode, "open_world_mode false for `{label}`");
            assert_eq!(pre.raw_category_label, label);
            assert!(
                pre.sub_archetypes.contains(&String::from(expected_arch)),
                "label `{label}` missing `{expected_arch}` in {:?}",
                pre.sub_archetypes
            );
            assert!(
                pre.static_facts
                    .iter()
                    .any(|f| f.contains("Open-world adaptive mode active for domain label")),
                "label `{label}` missing open-world label fact"
            );
            let md = pre.render_context_markdown();
            assert!(md.contains("open-world adaptive"));
            assert!(md.contains(label));
            let guidance = pre.render_planner_guidance();
            assert!(guidance.contains("Open-world adaptive mode"));
            assert!(guidance.contains(label));
        }

        Ok(())
    }

    #[test]
    fn mislabeled_misc_with_sol_and_py_blends_blockchain_and_crypto_with_probed_tools()
    -> CtfResult<()> {
        let dir = tempdir()?;
        fs::write(
            dir.path().join("Vault.sol"),
            "pragma solidity ^0.8.20;\ncontract Vault { function isSolved() external view returns (bool) { return true; } }\n",
        )?;
        fs::write(
            dir.path().join("chal.py"),
            "from Crypto.Util.number import bytes_to_long\nrsa = True\ne = 3\n",
        )?;

        let reg = CategoryStrategyRegistry::builtin();
        let probed_bins: BTreeSet<&str> = PROBED_BINARIES.iter().copied().collect();
        let probed_py_labels: Vec<&str> =
            PROBED_PYTHON_MODULES.iter().map(|(_, lbl)| *lbl).collect();
        let probed_py: BTreeSet<&str> = probed_py_labels.iter().copied().collect();
        let empty_tools = ToolchainInventory::default();
        let full_tools = ToolchainInventory::from_sets(PROBED_BINARIES, &probed_py_labels);

        let ch = make_test_challenge(
            "misc_hyb",
            "ChainCipher",
            "misc",
            "Inspect Vault.sol and chal.py",
        );
        let files = [String::from("Vault.sol"), String::from("chal.py")];
        let input = PreAnalysisInput {
            challenge: &ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &files,
            literal_urls: &[],
        };

        let pre_empty = reg.pre_analyze_with_toolchain("misc", &input, &empty_tools);
        let pre_full = reg.pre_analyze_with_toolchain("misc", &input, &full_tools);

        assert_eq!(pre_full.category, "general");
        assert!(pre_full.open_world_mode);
        assert_eq!(pre_full.raw_category_label, "misc");
        assert!(
            pre_full
                .sub_archetypes
                .contains(&String::from("hybrid_blockchain"))
        );
        assert!(
            pre_full
                .sub_archetypes
                .contains(&String::from("hybrid_crypto"))
        );
        assert!(pre_full.available_tools.contains(&String::from("forge")));
        assert!(pre_full.available_tools.contains(&String::from("sage")));
        assert!(pre_full.verifier_hints.prefer_escalate_verify);
        assert!(pre_full.missing_tools.is_empty());
        assert_eq!(pre_full.available_tools, pre_empty.missing_tools);
        for tool in &pre_full.available_tools {
            if let Some(py_label) = tool.strip_prefix("py:") {
                assert!(
                    probed_py.contains(py_label),
                    "unprobed Python module `{py_label}`"
                );
            } else {
                assert!(
                    probed_bins.contains(tool.as_str()),
                    "unprobed binary `{tool}`"
                );
            }
        }

        let mut mega_ch = make_test_challenge(
            "mega",
            "Omni",
            "custom-omni",
            "terraform flutter godot sdr qiskit grpc flask rsa pcap verilog torch elf",
        );
        mega_ch.connection_info = Some(String::from("nc 127.0.0.1 1337"));
        let mega_files = [
            String::from("main.tf"),
            String::from("app.apk"),
            String::from("game.wasm"),
            String::from("sig.wav"),
            String::from("circ.qasm"),
            String::from("doc.pdf"),
            String::from("api.proto"),
            String::from("Vault.sol"),
            String::from("net.pcapng"),
            String::from("top.v"),
            String::from("net.onnx"),
            String::from("index.html"),
            String::from("chall.sage"),
            String::from("bin.elf"),
            String::from("rootfs.squashfs"),
        ];
        let mega_input = PreAnalysisInput {
            challenge: &mega_ch,
            triage: None,
            challenge_dir: dir.path(),
            literal_files: &mega_files,
            literal_urls: &[],
        };
        let mega_empty = reg.pre_analyze_with_toolchain("custom-omni", &mega_input, &empty_tools);
        let mega_full = reg.pre_analyze_with_toolchain("custom-omni", &mega_input, &full_tools);
        assert!(mega_full.missing_tools.is_empty());
        assert_eq!(mega_full.available_tools, mega_empty.missing_tools);
        for expected in [
            "open_cloud_iac",
            "open_mobile_app",
            "open_firmware_embedded",
            "open_game_wasm_emu",
            "open_signal_dsp_data",
            "open_quantum_formal_vm",
            "open_document_media",
            "open_custom_protocol",
            "hybrid_blockchain",
            "hybrid_forensics",
            "hybrid_hardware",
            "hybrid_ai_ml",
            "hybrid_web",
            "hybrid_crypto",
            "hybrid_native_binary",
        ] {
            assert!(
                mega_full.sub_archetypes.contains(&String::from(expected)),
                "missing `{expected}` in {:?}",
                mega_full.sub_archetypes
            );
        }
        for tool in &mega_full.available_tools {
            if let Some(py_label) = tool.strip_prefix("py:") {
                assert!(
                    probed_py.contains(py_label),
                    "unprobed Python module `{py_label}`"
                );
            } else {
                assert!(
                    probed_bins.contains(tool.as_str()),
                    "unprobed binary `{tool}`"
                );
            }
        }

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let big_n = format!("0x{}", "a".repeat(512));
            let body = format!(
                "from Crypto.Util.number import bytes_to_long\nn1 = {big_n}\nn2 = {big_n}\ne = 3\nc = 123\n"
            );
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(body.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "dist/chall.py", body.as_bytes())?;
            builder.finish()?;
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf)?;
        fs::write(dir.path().join("handout.tar.gz"), gz.finish()?)?;

        let arc_ch = make_test_challenge("arc_rsa", "ArchiveRsa", "crypto", "See handout");
        let arc_files = [String::from("handout.tar.gz")];
        let arc_pre = reg.pre_analyze_with_toolchain(
            "crypto",
            &PreAnalysisInput {
                challenge: &arc_ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &arc_files,
                literal_urls: &[],
            },
            &full_tools,
        );
        assert!(arc_pre.sub_archetypes.contains(&String::from("rsa_small_e")));
        assert!(
            arc_pre
                .sub_archetypes
                .contains(&String::from("rsa_multi_modulus"))
        );

        Ok(())
    }

    #[test]
    fn binary_archive_peeking_magic_sniffing_firmware_and_anti_spam_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, bytes) in [
                ("classes.dex", b"dex\n035\x00binary".as_slice()),
                ("lib/arm64-v8a/libapp.so", b"\x7fELF\x02\x01\x01\x00".as_slice()),
                ("dumps/capture.pcapng", b"\x0a\x0d\x0d\x0abinary".as_slice()),
                ("weights/model.onnx", b"\x08\x07\x12\x00binary".as_slice()),
                ("README.txt", b"inspect everything".as_slice()),
            ] {
                zw.start_file(name, opts)
                    .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
                zw.write_all(bytes)?;
            }
            zw.finish()
                .map_err(|e| ctf_core::error::CtfError::internal(e.to_string()))?;
        }
        let zip_bytes = zip_buf.into_inner();
        for ext in ["zip", "ipa", "aar", "love"] {
            let p = dir.path().join(format!("bundle.{ext}"));
            fs::write(&p, &zip_bytes)?;
            let summary = peek_archive_summary(&p, 4, 4096, 16 * 1024);
            assert!(summary.all_member_paths.contains(&String::from("classes.dex")));
            assert!(
                summary
                    .all_member_paths
                    .contains(&String::from("lib/arm64-v8a/libapp.so"))
            );
            assert!(
                summary
                    .all_member_paths
                    .contains(&String::from("dumps/capture.pcapng"))
            );
            assert!(
                summary
                    .all_member_paths
                    .contains(&String::from("weights/model.onnx"))
            );
            assert_eq!(summary.text_entries.len(), 1);
            assert_eq!(
                summary.text_entries.first().map(|e| e.member_path.as_str()),
                Some("README.txt")
            );
        }

        let reg = CategoryStrategyRegistry::builtin();
        let tools = ToolchainInventory::from_sets(
            &["python3", "binwalk", "unsquashfs", "wasm2wat"],
            &["z3", "numpy"],
        );
        let zip_ch = make_test_challenge("zbin", "PackedApp", "misc", "Check archive");
        let zip_files = [String::from("bundle.zip")];
        let zip_pre = reg.pre_analyze_with_toolchain(
            "misc",
            &PreAnalysisInput {
                challenge: &zip_ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &zip_files,
                literal_urls: &[],
            },
            &tools,
        );
        assert!(zip_pre.sub_archetypes.contains(&String::from("open_mobile_app")));
        assert!(zip_pre.sub_archetypes.contains(&String::from("hybrid_forensics")));
        assert!(zip_pre.sub_archetypes.contains(&String::from("hybrid_ai_ml")));

        let magic_dir = tempdir()?;
        let mut magic_files = Vec::new();
        for i in 0..8 {
            let name = format!("src_{i}.py");
            fs::write(magic_dir.path().join(&name), "print('ok')\n")?;
            magic_files.push(name);
        }
        fs::write(magic_dir.path().join("blob_wasm"), b"\x00asm\x01\x00\x00\x00")?;
        fs::write(magic_dir.path().join("blob_fs"), b"hsqs\x01\x00\x00\x00")?;
        magic_files.push(String::from("blob_wasm"));
        magic_files.push(String::from("blob_fs"));
        let magic_ch = make_test_challenge("m1", "Blobs", "misc", "Unknown blobs");
        let magic_pre = reg.pre_analyze_with_toolchain(
            "misc",
            &PreAnalysisInput {
                challenge: &magic_ch,
                triage: None,
                challenge_dir: magic_dir.path(),
                literal_files: &magic_files,
                literal_urls: &[],
            },
            &tools,
        );
        assert!(
            magic_pre
                .sub_archetypes
                .contains(&String::from("open_game_wasm_emu"))
        );
        assert!(
            magic_pre
                .sub_archetypes
                .contains(&String::from("open_firmware_embedded"))
        );

        let spam_dir = tempdir()?;
        let spam_ch = make_test_challenge(
            "sp1",
            "WebShop",
            "web",
            "Rate-limit token bucket with C ABI contract and evm acronym in notes",
        );
        let spam_files = [
            String::from("logo.png"),
            String::from("icon.svg"),
            String::from("export.csv"),
        ];
        let spam_pre = reg.pre_analyze_with_toolchain(
            "web",
            &PreAnalysisInput {
                challenge: &spam_ch,
                triage: None,
                challenge_dir: spam_dir.path(),
                literal_files: &spam_files,
                literal_urls: &[],
            },
            &tools,
        );
        assert!(!spam_pre.sub_archetypes.contains(&String::from("open_cloud_iac")));
        assert!(!spam_pre.sub_archetypes.contains(&String::from("open_signal_dsp_data")));
        assert!(!spam_pre.sub_archetypes.contains(&String::from("open_document_media")));
        assert!(!spam_pre.sub_archetypes.contains(&String::from("hybrid_blockchain")));
        Ok(())
    }

    #[test]
    fn presigned_s3_artifact_download_url_in_elf_challenge_does_not_trigger_open_cloud_iac()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let elf_bytes = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        fs::write(dir.path().join("salt_shed"), elf_bytes)?;
        fs::write(
            dir.path().join("README.md"),
            concat!(
                "# Salt Shed\n\n",
                "Reverse engineer this compiled C binary to recover the flag.\n\n",
                "## Artifacts\n\n",
                "| File | URL |\n",
                "| --- | --- |\n",
                "| `salt_shed` | https://tuctf-s3.nyc3.digitaloceanspaces.com/uploads/salt_shed?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261205%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261205T000000Z&X-Amz-Signature=deadbeef |\n"
            ),
        )?;

        let reg = CategoryStrategyRegistry::builtin();
        let tools = ToolchainInventory::from_sets(&["python3", "file", "strings", "jq"], &[]);
        let salt_ch = make_test_challenge(
            "salt-shed",
            "Salt Shed",
            "reverse",
            "Download from https://tuctf-s3.nyc3.digitaloceanspaces.com/salt_shed?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2Fs3%2Faws4_request",
        );
        let salt_files = [String::from("salt_shed"), String::from("README.md")];
        let salt_pre = reg.pre_analyze_with_toolchain(
            "reverse",
            &PreAnalysisInput {
                challenge: &salt_ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &salt_files,
                literal_urls: &[],
            },
            &tools,
        );
        assert!(
            !salt_pre
                .sub_archetypes
                .contains(&String::from("open_cloud_iac")),
            "C ELF with S3 artifact download URL must not trigger open_cloud_iac: {:?}",
            salt_pre.sub_archetypes
        );

        let bare_s3_ch = make_test_challenge(
            "bare-s3-elf",
            "Register S3",
            "reverse",
            "Inspect stage s3 in the compiled binary.",
        );
        let bare_s3_pre = reg.pre_analyze_with_toolchain(
            "reverse",
            &PreAnalysisInput {
                challenge: &bare_s3_ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &[String::from("salt_shed")],
                literal_urls: &[],
            },
            &tools,
        );
        assert!(
            !bare_s3_pre
                .sub_archetypes
                .contains(&String::from("open_cloud_iac")),
            "C ELF with bare s3 token and no IaC files must not trigger open_cloud_iac: {:?}",
            bare_s3_pre.sub_archetypes
        );

        let real_s3_ch = make_test_challenge(
            "real-s3-bucket",
            "Bucket Audit",
            "reverse",
            "The binary reads credentials for an S3 bucket ACL policy.",
        );
        let real_s3_pre = reg.pre_analyze_with_toolchain(
            "reverse",
            &PreAnalysisInput {
                challenge: &real_s3_ch,
                triage: None,
                challenge_dir: dir.path(),
                literal_files: &[String::from("salt_shed")],
                literal_urls: &[],
            },
            &tools,
        );
        assert!(
            real_s3_pre
                .sub_archetypes
                .contains(&String::from("open_cloud_iac")),
            "real S3 bucket policy challenge must still trigger open_cloud_iac"
        );

        let cloud_dir = tempdir()?;
        fs::write(
            cloud_dir.path().join("README.md"),
            concat!(
                "# Cloud Audit\n\n",
                "## Artifacts\n\n",
                "- https://tuctf-s3.nyc3.digitaloceanspaces.com/bundle.tar.gz\n\n",
                "## Notes\n\n",
                "Audit the Kubernetes RBAC manifest and Terraform IAM roles.\n"
            ),
        )?;
        fs::write(cloud_dir.path().join("main.tf"), "resource \"aws_iam_role\" \"r\" {}\n")?;
        let cloud_ch = make_test_challenge("real-cloud", "Cloud Audit", "cloud", "Audit IaC");
        let cloud_files = [String::from("README.md"), String::from("main.tf")];
        let cloud_pre = reg.pre_analyze_with_toolchain(
            "cloud",
            &PreAnalysisInput {
                challenge: &cloud_ch,
                triage: None,
                challenge_dir: cloud_dir.path(),
                literal_files: &cloud_files,
                literal_urls: &[],
            },
            &tools,
        );
        assert!(
            cloud_pre
                .sub_archetypes
                .contains(&String::from("open_cloud_iac")),
            "real Cloud/IaC challenge must still trigger open_cloud_iac"
        );
        Ok(())
    }
}
