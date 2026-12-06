use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use chrono::Utc;
use ctf_core::error::CtfResult;
use ctf_core::models::{
    ArchiveTriage, BinaryTriage, BlockchainTriage, ChallengeId, ContainerTriage, CryptoTriage,
    ForensicTriage, MediaTriage, MlTriage, TriageReport, WebTriage,
};
use rayon::prelude::*;

use super::archive::{ArchiveKind, detect_archive_kind};
use super::binary::{
    inspect_apk_or_jar_file, inspect_binary_safe, is_apk_or_jar_zip, looks_like_binary_or_bytecode,
};
use super::blockchain::{
    dedup_blockchain, inspect_blockchain_content, inspect_json_for_evm_artifact,
    is_blockchain_inspectable, merge_blockchain,
};
use super::forensics::{
    inspect_forensics_bytes, inspect_forensics_file, is_forensics_inspectable,
};
use super::media::{inspect_media_bytes, is_media_inspectable};
use super::ml::{inspect_ml_bytes, inspect_ml_file, is_ml_inspectable};
use super::web_crypto::{
    append_config_summary, detect_host_libc, infer_libc_from_image, inspect_text_content,
    is_text_inspectable, libc_versions_mismatch,
};
use crate::extract_archive::{extracted_archive_names_set, is_extracted_metadata_or_staging};

pub const DEFAULT_MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 256;
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;
pub const DEFAULT_MAX_TEXT_BYTES: usize = 512 * 1024;
pub const DEFAULT_MAX_WALK_FILES: usize = 2048;
pub const DEFAULT_MAX_WALK_DEPTH: usize = 12;

#[derive(Debug, Clone)]
pub struct TriageConfig {
    pub max_binary_bytes: u64,
    pub max_archive_bytes: u64,
    pub max_archive_entries: usize,
    pub max_compression_ratio: u64,
    pub max_text_bytes: usize,
    pub max_walk_files: usize,
    pub max_walk_depth: usize,
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            max_binary_bytes: DEFAULT_MAX_BINARY_BYTES,
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_archive_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_walk_files: DEFAULT_MAX_WALK_FILES,
            max_walk_depth: DEFAULT_MAX_WALK_DEPTH,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AutoTriageEngine {
    pub(super) config: TriageConfig,
}

#[derive(Debug, Clone)]
struct WalkEntry {
    rel_path: String,
    abs_path: PathBuf,
    size_bytes: u64,
}

#[derive(Debug, Default)]
pub(super) struct FileTriageOutcome {
    pub(super) mime_types: Vec<String>,
    pub(super) binaries: Vec<BinaryTriage>,
    pub(super) container: Option<ContainerTriage>,
    pub(super) web: Option<WebTriage>,
    pub(super) crypto: Option<CryptoTriage>,
    pub(super) archives: Vec<ArchiveTriage>,
    pub(super) media: Vec<MediaTriage>,
    pub(super) forensics: Vec<ForensicTriage>,
    pub(super) ml: Vec<MlTriage>,
    pub(super) blockchain: Option<BlockchainTriage>,
    pub(super) signals: Vec<String>,
    pub(super) warnings: Vec<String>,
    pub(super) truncated: bool,
}

impl AutoTriageEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: TriageConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &TriageConfig {
        &self.config
    }

    fn inspect_entries_bounded(
        &self,
        entries: &[WalkEntry],
        extracted_archives: &BTreeSet<String>,
    ) -> Vec<FileTriageOutcome> {
        let inspect_one = |entry: &WalkEntry| {
            let already_extracted =
                extracted_archives.contains(&entry.rel_path.to_ascii_lowercase());
            self.inspect_file_entry(entry, already_extracted)
        };
        if entries.len() <= 4 {
            return entries.iter().map(inspect_one).collect();
        }
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2)
            .clamp(2, 4)
            .min(entries.len());
        match rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|idx| format!("ctf-triage-{idx}"))
            .build()
        {
            Ok(pool) => pool.install(|| entries.par_iter().map(inspect_one).collect()),
            Err(_) => entries.iter().map(inspect_one).collect(),
        }
    }

    pub fn triage_dir(
        &self,
        challenge_dir: &Path,
        challenge_id: Option<ChallengeId>,
    ) -> CtfResult<TriageReport> {
        let mut report = TriageReport {
            challenge_id,
            schema_version: 1,
            generated_at_unix: Utc::now().timestamp(),
            ..TriageReport::default()
        };

        if !challenge_dir.exists() {
            return Ok(report);
        }

        let mut entries = Vec::new();
        let mut walk_warnings = Vec::new();
        let mut walk_truncated = false;
        self.collect_files(
            challenge_dir,
            challenge_dir,
            0,
            &mut entries,
            &mut walk_warnings,
            &mut walk_truncated,
        )?;

        report.file_count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        report.total_bytes = entries
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        report.truncated = walk_truncated;

        let extracted_archives = extracted_archive_names_set(challenge_dir);
        let outcomes: Vec<FileTriageOutcome> =
            self.inspect_entries_bounded(&entries, &extracted_archives);

        let mut mime_set = BTreeSet::new();
        let mut signal_set = BTreeSet::new();
        let mut warning_set: BTreeSet<String> = walk_warnings.into_iter().collect();
        let mut binaries = Vec::new();
        let mut archives = Vec::new();
        let mut media = Vec::new();
        let mut forensics = Vec::new();
        let mut ml = Vec::new();
        let mut container_acc = ContainerTriage::default();
        let mut has_container = false;
        let mut web_acc = WebTriage::default();
        let mut has_web = false;
        let mut crypto_acc = CryptoTriage::default();
        let mut has_crypto = false;
        let mut blockchain_acc = BlockchainTriage::default();
        let mut has_blockchain = false;

        for outcome in outcomes {
            if outcome.truncated {
                report.truncated = true;
            }
            for mime in outcome.mime_types {
                mime_set.insert(mime);
            }
            for sig in outcome.signals {
                signal_set.insert(sig);
            }
            for warn in outcome.warnings {
                warning_set.insert(warn);
            }
            binaries.extend(outcome.binaries);
            archives.extend(outcome.archives);
            media.extend(outcome.media);
            forensics.extend(outcome.forensics);
            ml.extend(outcome.ml);
            if let Some(c) = outcome.container {
                has_container = true;
                merge_container(&mut container_acc, c);
            }
            if let Some(w) = outcome.web {
                has_web = true;
                merge_web(&mut web_acc, w);
            }
            if let Some(cr) = outcome.crypto {
                has_crypto = true;
                merge_crypto(&mut crypto_acc, cr);
            }
            if let Some(bc) = outcome.blockchain {
                has_blockchain = true;
                merge_blockchain(&mut blockchain_acc, bc);
            }
        }

        binaries.sort_by(|a, b| {
            role_rank(a.role.as_deref())
                .cmp(&role_rank(b.role.as_deref()))
                .then_with(|| a.path.cmp(&b.path))
        });
        archives.sort_by(|a, b| a.path.cmp(&b.path));
        media.sort_by(|a, b| a.path.cmp(&b.path));
        forensics.sort_by(|a, b| a.path.cmp(&b.path));
        ml.sort_by(|a, b| a.path.cmp(&b.path));
        report.detected_mime_types = mime_set.into_iter().collect();
        report.binaries = binaries;
        report.archives = archives;
        report.media = media;
        report.forensics = forensics;
        report.ml = ml;
        if has_container {
            dedup_container(&mut container_acc);
            signal_set.insert(String::from("docker_container"));
            if container_acc.runtime_libc_mismatch {
                signal_set.insert(String::from("runtime_libc_mismatch"));
                warning_set.insert(format!(
                    "runtime libc mismatch: container={} host={}",
                    container_acc.inferred_libc.as_deref().unwrap_or("unknown"),
                    container_acc.host_libc.as_deref().unwrap_or("unknown")
                ));
            }
            if !container_acc.dns_servers.is_empty() {
                signal_set.insert(String::from("compose_custom_dns"));
            }
            report.container = Some(container_acc);
        }
        if has_web {
            dedup_web(&mut web_acc);
            for fw in &web_acc.frameworks {
                signal_set.insert(format!("web_{fw}"));
            }
            report.web = Some(web_acc);
        }
        if has_crypto {
            dedup_crypto(&mut crypto_acc);
            for prim in &crypto_acc.primitives {
                let normalized = prim.to_ascii_lowercase().replace(['/', '-', ' '], "_");
                signal_set.insert(format!("crypto_{normalized}"));
            }
            report.crypto = Some(crypto_acc);
        }
        if has_blockchain {
            dedup_blockchain(&mut blockchain_acc);
            for fw in &blockchain_acc.frameworks {
                signal_set.insert(format!("blockchain_{fw}"));
            }
            for lang in &blockchain_acc.languages {
                signal_set.insert(format!("blockchain_{lang}"));
            }
            report.blockchain = Some(blockchain_acc);
        }
        report.signals = signal_set.into_iter().collect();
        report.warnings = warning_set.into_iter().collect();

        Ok(report)
    }

    pub fn triage_targets_parallel(
        &self,
        targets: &[(ChallengeId, PathBuf)],
        flag_format: Option<&str>,
    ) -> Vec<(ChallengeId, CtfResult<TriageReport>)> {
        let _ = flag_format;
        targets
            .par_iter()
            .map(|(id, dir)| (id.clone(), self.triage_dir(dir, Some(id.clone()))))
            .collect()
    }

    pub fn triage_bytes(&self, rel_path: &str, bytes: &[u8]) -> Option<BinaryTriage> {
        let mut warnings = Vec::new();
        let mut signals = Vec::new();
        inspect_binary_safe(
            rel_path,
            bytes,
            bytes.len() as u64,
            &mut signals,
            &mut warnings,
        )
    }

    fn collect_files(
        &self,
        root: &Path,
        dir: &Path,
        depth: usize,
        out: &mut Vec<WalkEntry>,
        warnings: &mut Vec<String>,
        truncated: &mut bool,
    ) -> CtfResult<()> {
        if depth > self.config.max_walk_depth {
            *truncated = true;
            warnings.push(format!(
                "skipped directory beyond depth {}: {}",
                self.config.max_walk_depth,
                dir.display()
            ));
            return Ok(());
        }

        let read_dir = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(format!("failed to read directory {}: {err}", dir.display()));
                return Ok(());
            }
        };

        let mut children: Vec<PathBuf> = Vec::new();
        for item in read_dir {
            match item {
                Ok(entry) => children.push(entry.path()),
                Err(err) => warnings.push(format!("directory entry error: {err}")),
            }
        }
        children.sort();

        for path in children {
            if out.len() >= self.config.max_walk_files {
                *truncated = true;
                warnings.push(format!(
                    "walk truncated at {} files",
                    self.config.max_walk_files
                ));
                return Ok(());
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    warnings.push(format!("stat failed for {}: {err}", path.display()));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                warnings.push(format!("skipped symlink {}", path.display()));
                continue;
            }

            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && (is_extracted_metadata_or_staging(name) || name.starts_with(".ctf_tmp_"))
            {
                continue;
            }

            if meta.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    let low = name.to_ascii_lowercase();
                    if matches!(
                        low.as_str(),
                        "node_modules"
                            | ".next"
                            | ".nuxt"
                            | "dist"
                            | "build"
                            | "vendor"
                            | ".venv"
                            | "venv"
                            | "target"
                            | "coverage"
                            | "__pycache__"
                            | ".pytest_cache"
                            | ".mypy_cache"
                    ) {
                        continue;
                    }
                }
                self.collect_files(root, &path, depth + 1, out, warnings, truncated)?;
                continue;
            }

            if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(WalkEntry {
                    rel_path: rel,
                    abs_path: path,
                    size_bytes: meta.len(),
                });
            }
        }

        Ok(())
    }

    fn inspect_file_entry(&self, entry: &WalkEntry, already_extracted: bool) -> FileTriageOutcome {
        let mut outcome = FileTriageOutcome::default();

        let mut file = match File::open(&entry.abs_path) {
            Ok(f) => f,
            Err(err) => {
                outcome
                    .warnings
                    .push(format!("failed opening {}: {err}", entry.rel_path));
                return outcome;
            }
        };

        let probe_cap = usize::try_from(entry.size_bytes.min(8192)).unwrap_or(8192);
        let mut header = Vec::with_capacity(probe_cap);
        if let Err(err) = file.by_ref().take(8192).read_to_end(&mut header) {
            outcome
                .warnings
                .push(format!("failed reading {}: {err}", entry.rel_path));
            return outcome;
        }

        let inferred_mime = detect_mime(&header, &entry.rel_path);
        if let Some(mime) = inferred_mime.as_ref() {
            outcome.mime_types.push(mime.clone());
        }

        if is_ml_inspectable(&entry.rel_path, &header) {
            inspect_ml_file(
                &entry.rel_path,
                &mut file,
                entry.size_bytes,
                &header,
                &mut outcome,
            );
            return outcome;
        }

        if is_forensics_inspectable(&entry.rel_path, &header) {
            inspect_forensics_file(
                &entry.rel_path,
                &entry.abs_path,
                &mut file,
                entry.size_bytes,
                &header,
                &mut outcome,
            );
            return outcome;
        }

        if let Some(archive_kind) = detect_archive_kind(&entry.rel_path, &header) {
            if already_extracted {
                if archive_kind == ArchiveKind::Zip {
                    if let Err(err) = file.seek(SeekFrom::Start(0)) {
                        outcome.warnings.push(format!(
                            "failed rewinding archive {}: {err}",
                            entry.rel_path
                        ));
                        return outcome;
                    }
                    self.peek_zip_metadata_only(
                        file,
                        &entry.rel_path,
                        entry.size_bytes,
                        &mut outcome,
                    );
                }
                return outcome;
            }
            if let Err(err) = file.seek(SeekFrom::Start(0)) {
                outcome.warnings.push(format!(
                    "failed rewinding archive {}: {err}",
                    entry.rel_path
                ));
                return outcome;
            }
            self.peek_archive(
                file,
                &entry.rel_path,
                entry.size_bytes,
                archive_kind,
                &mut outcome,
            );
            return outcome;
        }

        if is_apk_or_jar_zip(&entry.rel_path, &header) {
            if file.seek(SeekFrom::Start(0)).is_ok()
                && let Some(bin) = inspect_apk_or_jar_file(
                    &entry.rel_path,
                    entry.size_bytes,
                    file,
                    &mut outcome.signals,
                    &mut outcome.warnings,
                )
            {
                outcome.binaries.push(bin);
            }
            return outcome;
        }

        if looks_like_binary_or_bytecode(&entry.rel_path, &header) {
            if entry.size_bytes > self.config.max_binary_bytes {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "skipped binary parsing for {}: size {} exceeds {} byte cap",
                    entry.rel_path, entry.size_bytes, self.config.max_binary_bytes
                ));
                return outcome;
            }
            if header.len() == 8192 && self.config.max_binary_bytes > 8192 {
                let target_cap =
                    usize::try_from(entry.size_bytes.min(self.config.max_binary_bytes))
                        .unwrap_or(8192);
                header.reserve(target_cap.saturating_sub(header.len()));
                let remaining = self
                    .config
                    .max_binary_bytes
                    .saturating_sub(header.len() as u64);
                if let Err(err) = file
                    .by_ref()
                    .take(remaining.saturating_add(1))
                    .read_to_end(&mut header)
                {
                    outcome
                        .warnings
                        .push(format!("failed reading binary {}: {err}", entry.rel_path));
                    return outcome;
                }
                if (header.len() as u64) > self.config.max_binary_bytes {
                    outcome.truncated = true;
                    outcome.warnings.push(format!(
                        "skipped binary parsing for {}: exceeded {} byte cap",
                        entry.rel_path, self.config.max_binary_bytes
                    ));
                    return outcome;
                }
            }
            if let Some(bin) = inspect_binary_safe(
                &entry.rel_path,
                &header,
                entry.size_bytes,
                &mut outcome.signals,
                &mut outcome.warnings,
            ) {
                outcome.binaries.push(bin);
            }
            return outcome;
        }

        if is_media_inspectable(&entry.rel_path, &header) {
            if entry.size_bytes > self.config.max_binary_bytes {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "truncated media inspection for {}: size {} exceeds {} byte cap",
                    entry.rel_path, entry.size_bytes, self.config.max_binary_bytes
                ));
            } else if header.len() == 8192 && self.config.max_binary_bytes > 8192 {
                let target_cap =
                    usize::try_from(entry.size_bytes.min(self.config.max_binary_bytes))
                        .unwrap_or(8192);
                header.reserve(target_cap.saturating_sub(header.len()));
                let remaining = self
                    .config
                    .max_binary_bytes
                    .saturating_sub(header.len() as u64);
                if let Err(err) = file
                    .by_ref()
                    .take(remaining.saturating_add(1))
                    .read_to_end(&mut header)
                {
                    outcome
                        .warnings
                        .push(format!("failed reading media {}: {err}", entry.rel_path));
                    return outcome;
                }
                if (header.len() as u64) > self.config.max_binary_bytes {
                    outcome.truncated = true;
                    outcome.warnings.push(format!(
                        "truncated media inspection for {}: exceeded {} byte cap",
                        entry.rel_path, self.config.max_binary_bytes
                    ));
                    header.truncate(
                        usize::try_from(self.config.max_binary_bytes).unwrap_or(header.len()),
                    );
                }
            }
            if let Some(m) = inspect_media_bytes(&entry.rel_path, &header) {
                if m.trailing_bytes > 0 {
                    outcome.signals.push(String::from("media_trailing_bytes"));
                }
                if m.details.iter().any(|d| d.starts_with("bad_crc:")) {
                    outcome.signals.push(String::from("png_bad_crc"));
                }
                outcome.media.push(m);
            }
            return outcome;
        }

        let is_bc = is_blockchain_inspectable(&entry.rel_path);
        let is_txt = is_text_inspectable(&entry.rel_path, &header);
        if is_bc || is_txt {
            if header.len() == 8192 && self.config.max_text_bytes > 8192 {
                let target_cap = usize::try_from(entry.size_bytes)
                    .unwrap_or(self.config.max_text_bytes)
                    .min(self.config.max_text_bytes);
                header.reserve(target_cap.saturating_sub(header.len()));
                let remaining = self.config.max_text_bytes.saturating_sub(header.len()) as u64;
                if let Err(err) = file.by_ref().take(remaining).read_to_end(&mut header) {
                    outcome
                        .warnings
                        .push(format!("failed reading text {}: {err}", entry.rel_path));
                    return outcome;
                }
            }
            let slice = header
                .get(..header.len().min(self.config.max_text_bytes))
                .unwrap_or(&header);
            if is_bc {
                inspect_blockchain_content(&entry.rel_path, slice, &mut outcome);
            }
            if is_txt {
                inspect_text_content(&entry.rel_path, slice, &mut outcome);
                inspect_json_for_evm_artifact(&entry.rel_path, slice, &mut outcome);
            }
        }

        outcome
    }

    pub(super) fn inspect_in_memory_entry(
        &self,
        virtual_path: &str,
        bytes: &[u8],
        outcome: &mut FileTriageOutcome,
    ) {
        if let Some(mime) = detect_mime(bytes, virtual_path) {
            outcome.mime_types.push(mime);
        }
        if is_ml_inspectable(virtual_path, bytes) {
            inspect_ml_bytes(virtual_path, bytes, outcome);
            return;
        }
        if is_forensics_inspectable(virtual_path, bytes) {
            inspect_forensics_bytes(virtual_path, bytes, outcome);
            return;
        }
        if looks_like_binary_or_bytecode(virtual_path, bytes) {
            if (bytes.len() as u64) <= self.config.max_binary_bytes
                && let Some(bin) = inspect_binary_safe(
                    virtual_path,
                    bytes,
                    bytes.len() as u64,
                    &mut outcome.signals,
                    &mut outcome.warnings,
                )
            {
                outcome.binaries.push(bin);
            }
            return;
        }
        if is_media_inspectable(virtual_path, bytes) {
            if let Some(m) = inspect_media_bytes(virtual_path, bytes) {
                if m.trailing_bytes > 0 {
                    outcome.signals.push(String::from("media_trailing_bytes"));
                }
                if m.details.iter().any(|d| d.starts_with("bad_crc:")) {
                    outcome.signals.push(String::from("png_bad_crc"));
                }
                outcome.media.push(m);
            }
            return;
        }
        let is_bc = is_blockchain_inspectable(virtual_path);
        let is_txt = is_text_inspectable(virtual_path, bytes);
        if is_bc || is_txt {
            let slice = bytes
                .get(..bytes.len().min(self.config.max_text_bytes))
                .unwrap_or(bytes);
            if is_bc {
                inspect_blockchain_content(virtual_path, slice, outcome);
            }
            if is_txt {
                inspect_text_content(virtual_path, slice, outcome);
                inspect_json_for_evm_artifact(virtual_path, slice, outcome);
            }
        }
    }
}

fn role_rank(role: Option<&str>) -> u8 {
    match role {
        Some("executable") => 0,
        Some("libc") => 1,
        Some("shared_lib") => 2,
        Some("linker") => 3,
        _ => 4,
    }
}

pub(super) fn detect_mime(bytes: &[u8], rel_path: &str) -> Option<String> {
    if bytes.starts_with(b"\x00asm") {
        return Some(String::from("application/wasm"));
    }
    if let Some(kind) = infer::get(bytes) {
        return Some(kind.mime_type().to_owned());
    }
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".py") {
        return Some(String::from("text/x-python"));
    }
    if lower.ends_with(".c") || lower.ends_with(".h") {
        return Some(String::from("text/x-c"));
    }
    if lower.ends_with(".rs") {
        return Some(String::from("text/x-rust"));
    }
    if lower.ends_with(".js") {
        return Some(String::from("application/javascript"));
    }
    if lower.ends_with(".json") {
        return Some(String::from("application/json"));
    }
    if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        return Some(String::from("application/yaml"));
    }
    None
}

pub(super) fn merge_outcome(dst: &mut FileTriageOutcome, src: FileTriageOutcome) {
    dst.mime_types.extend(src.mime_types);
    dst.binaries.extend(src.binaries);
    dst.archives.extend(src.archives);
    dst.media.extend(src.media);
    dst.forensics.extend(src.forensics);
    dst.ml.extend(src.ml);
    if let Some(c) = src.container {
        if let Some(existing) = dst.container.as_mut() {
            merge_container(existing, c);
        } else {
            dst.container = Some(c);
        }
    }
    if let Some(w) = src.web {
        if let Some(existing) = dst.web.as_mut() {
            merge_web(existing, w);
        } else {
            dst.web = Some(w);
        }
    }
    if let Some(cr) = src.crypto {
        if let Some(existing) = dst.crypto.as_mut() {
            merge_crypto(existing, cr);
        } else {
            dst.crypto = Some(cr);
        }
    }
    if let Some(bc) = src.blockchain {
        if let Some(existing) = dst.blockchain.as_mut() {
            merge_blockchain(existing, bc);
        } else {
            dst.blockchain = Some(bc);
        }
    }
    dst.signals.extend(src.signals);
    dst.warnings.extend(src.warnings);
    dst.truncated |= src.truncated;
}

pub(super) fn merge_container(dst: &mut ContainerTriage, src: ContainerTriage) {
    let src_has_dockerfile = src.has_dockerfile;
    dst.has_dockerfile |= src.has_dockerfile;
    dst.has_compose |= src.has_compose;
    dst.base_images.extend(src.base_images);
    dst.exposed_ports.extend(src.exposed_ports);
    dst.services.extend(src.services);
    dst.env_keys.extend(src.env_keys);
    if src_has_dockerfile && src.runtime_base_image.is_some() {
        dst.runtime_base_image = src.runtime_base_image;
        dst.inferred_libc = src.inferred_libc;
    } else {
        if dst.runtime_base_image.is_none() {
            dst.runtime_base_image = src.runtime_base_image;
        }
        if dst.inferred_libc.is_none() {
            dst.inferred_libc = src.inferred_libc;
        }
    }
    if dst.host_libc.is_none() {
        dst.host_libc = src.host_libc;
    }
    dst.runtime_libc_mismatch |= src.runtime_libc_mismatch;
    dst.networks.extend(src.networks);
    dst.aliases.extend(src.aliases);
    dst.links.extend(src.links);
    dst.dns_servers.extend(src.dns_servers);
    dst.extra_hosts.extend(src.extra_hosts);
}

fn dedup_container(c: &mut ContainerTriage) {
    dedup_strings_preserve_order(&mut c.base_images);
    let ports: BTreeSet<u16> = c.exposed_ports.drain(..).collect();
    c.exposed_ports = ports.into_iter().collect();
    dedup_strings(&mut c.services);
    dedup_strings(&mut c.env_keys);
    dedup_strings(&mut c.networks);
    dedup_strings(&mut c.aliases);
    dedup_strings(&mut c.links);
    dedup_strings(&mut c.dns_servers);
    dedup_strings(&mut c.extra_hosts);

    if c.runtime_base_image.is_none()
        && let Some(last) = c.base_images.last()
    {
        c.runtime_base_image = Some(last.clone());
    }
    if c.inferred_libc.is_none() {
        c.inferred_libc = c
            .runtime_base_image
            .as_deref()
            .and_then(infer_libc_from_image)
            .or_else(|| {
                c.base_images
                    .iter()
                    .rev()
                    .find_map(|img| infer_libc_from_image(img))
            });
    }
    if c.host_libc.is_none() {
        c.host_libc = detect_host_libc();
    }
    if let (Some(inferred), Some(host)) = (&c.inferred_libc, &c.host_libc) {
        c.runtime_libc_mismatch = libc_versions_mismatch(inferred, host);
    }
}

pub(super) fn merge_web(dst: &mut WebTriage, src: WebTriage) {
    dst.frameworks.extend(src.frameworks);
    dst.languages.extend(src.languages);
    dst.routes.extend(src.routes);
    dst.endpoints.extend(src.endpoints);
    dst.interesting_files.extend(src.interesting_files);
    dst.security_headers.extend(src.security_headers);
    dst.cookie_flags.extend(src.cookie_flags);
    dst.bot_constraints.extend(src.bot_constraints);
    dst.dom_sinks.extend(src.dom_sinks);
    dst.cdn_origins.extend(src.cdn_origins);
    dst.runtime_env_hints.extend(src.runtime_env_hints);
    if let Some(ref tls) = src.tls_config {
        for part in tls.split("; ") {
            append_config_summary(&mut dst.tls_config, part);
        }
    }
    if let Some(ref dns) = src.dns_config {
        for part in dns.split("; ") {
            append_config_summary(&mut dst.dns_config, part);
        }
    }
}

fn dedup_web(w: &mut WebTriage) {
    dedup_strings(&mut w.frameworks);
    dedup_strings(&mut w.languages);
    dedup_strings(&mut w.routes);
    dedup_strings(&mut w.endpoints);
    dedup_strings(&mut w.interesting_files);
    dedup_strings(&mut w.security_headers);
    dedup_strings(&mut w.cookie_flags);
    dedup_strings(&mut w.bot_constraints);
    dedup_strings(&mut w.dom_sinks);
    dedup_strings(&mut w.cdn_origins);
    dedup_strings(&mut w.runtime_env_hints);
}

pub(super) fn merge_crypto(dst: &mut CryptoTriage, src: CryptoTriage) {
    dst.primitives.extend(src.primitives);
    dst.libraries.extend(src.libraries);
    dst.parameters_detected.extend(src.parameters_detected);
    dst.sage_or_math_files.extend(src.sage_or_math_files);
}

fn dedup_crypto(cr: &mut CryptoTriage) {
    dedup_strings(&mut cr.primitives);
    dedup_strings(&mut cr.libraries);
    dedup_strings(&mut cr.parameters_detected);
    dedup_strings(&mut cr.sage_or_math_files);
}

fn dedup_strings(items: &mut Vec<String>) {
    let set: BTreeSet<String> = items.drain(..).collect();
    *items = set.into_iter().collect();
}

fn dedup_strings_preserve_order(items: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    *items = out;
}
