use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Component, Path, PathBuf};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::sanitize_dir_name;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PUBLIC, MODE_EXEC, MODE_PUBLIC, SyncPolicy, ensure_dir_mode,
};
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::range::compute_file_blake3;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const EXTRACTED_MARKER_FILE: &str = ".ctf_extracted.json";
pub const EXTRACT_STAGING_PREFIX: &str = ".ctf_tmp_extract_";
pub const EXTRACTED_SUBDIR_NAME: &str = "extracted";

pub const DEFAULT_MAX_EXTRACT_FILES: usize = 512;
pub const DEFAULT_MAX_EXTRACT_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_EXTRACT_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_EXTRACT_RATIO: u64 = 100;
pub const DEFAULT_MAX_EXTRACT_NESTING_DEPTH: usize = 1;

const XZ_EXTRACT_MEM_LIMIT_KB: u32 = 64 * 1024;
const ZSTD_WINDOW_LOG_MAX: u32 = 27;
const EXTRACT_MANIFEST_VERSION: u32 = 1;
const RATIO_MIN_UNCOMPRESSED_FLOOR: u64 = 64 * 1024;
const COPY_BUF_BYTES: usize = 64 * 1024;

const NON_ARCHIVE_ZIP_CONTAINERS: &[&str] = &[
    ".pt", ".pth", ".ckpt", ".npz", ".keras", ".jar", ".apk", ".docx", ".docm", ".xlsx", ".xlsm",
    ".pptx", ".pptm", ".odt", ".ods", ".odp", ".whl", ".egg", ".epub", ".ipa", ".aar", ".war",
    ".ear", ".xpi", ".vsix", ".nupkg",
];

pub(crate) fn is_non_archive_zip_container(lower: &str) -> bool {
    NON_ARCHIVE_ZIP_CONTAINERS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

const fn default_manifest_schema_version() -> u32 {
    EXTRACT_MANIFEST_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtractArchiveKind {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarZst,
    SingleGz,
    SingleXz,
    SingleZst,
    Unsupported,
}

impl ExtractArchiveKind {
    const fn is_compressed(self) -> bool {
        !matches!(self, Self::Tar)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedArchiveRecord {
    pub archive_name: String,
    pub archive_blake3: String,
    #[serde(default)]
    pub extracted_rel_paths: Vec<String>,
    pub extracted_dir: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedManifest {
    #[serde(default = "default_manifest_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub archives: Vec<ExtractedArchiveRecord>,
}

#[derive(Debug, Clone)]
pub struct ExtractConfig {
    pub max_files: usize,
    pub max_single_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_ratio: u64,
    pub max_nesting_depth: usize,
}

impl Default for ExtractConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_EXTRACT_FILES,
            max_single_file_bytes: DEFAULT_MAX_EXTRACT_SINGLE_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_EXTRACT_TOTAL_BYTES,
            max_ratio: DEFAULT_MAX_EXTRACT_RATIO,
            max_nesting_depth: DEFAULT_MAX_EXTRACT_NESTING_DEPTH,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveExtractStatus {
    Extracted,
    AlreadyExtracted,
    SkippedEncrypted,
    SkippedUnsafe(String),
    SkippedBomb(String),
    SkippedOversized,
    SkippedUnsupported,
    SkippedEmpty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveExtractOutcome {
    pub archive_name: String,
    pub status: ArchiveExtractStatus,
    pub extracted_dir: Option<String>,
    pub extracted_files: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoExtractReport {
    pub newly_extracted: usize,
    pub already_extracted: usize,
    pub skipped: usize,
    pub outcomes: Vec<ArchiveExtractOutcome>,
    pub warnings: Vec<String>,
}

enum ExtractAbort {
    Encrypted,
    Unsafe(String),
    Bomb(String),
    Oversized,
    Io(String),
}

pub fn is_extracted_metadata_or_staging(name: &str) -> bool {
    name == EXTRACTED_MARKER_FILE || name.starts_with(EXTRACT_STAGING_PREFIX)
}

pub fn load_extracted_manifest(challenge_files_dir: &Path) -> ExtractedManifest {
    let marker_path = challenge_files_dir.join(EXTRACTED_MARKER_FILE);
    let Ok(meta) = fs::symlink_metadata(&marker_path) else {
        return ExtractedManifest::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
        return ExtractedManifest::default();
    }
    let Ok(raw) = fs::read_to_string(&marker_path) else {
        return ExtractedManifest::default();
    };
    if let Ok(manifest) = serde_json::from_str::<ExtractedManifest>(&raw) {
        return manifest;
    }
    if let Ok(records) = serde_json::from_str::<Vec<ExtractedArchiveRecord>>(&raw) {
        return ExtractedManifest {
            schema_version: EXTRACT_MANIFEST_VERSION,
            archives: records,
        };
    }
    ExtractedManifest::default()
}

pub fn extracted_dirs_set(challenge_files_dir: &Path) -> BTreeSet<String> {
    let manifest = load_extracted_manifest(challenge_files_dir);
    let mut dirs = BTreeSet::new();
    for rec in manifest.archives {
        if let Some(norm) = normalize_rel_posix(&rec.extracted_dir) {
            dirs.insert(norm.to_ascii_lowercase());
        }
    }
    dirs
}

fn extracted_record_files_exist(challenge_files_dir: &Path, rec: &ExtractedArchiveRecord) -> bool {
    let Some(norm_dir) = normalize_rel_posix(&rec.extracted_dir) else {
        return false;
    };
    if !challenge_files_dir.join(&norm_dir).is_dir() || rec.extracted_rel_paths.is_empty() {
        return false;
    }
    rec.extracted_rel_paths.iter().all(|rel| {
        normalize_rel_posix(rel).is_some_and(|norm| challenge_files_dir.join(norm).is_file())
    })
}

pub fn extracted_archive_names_set(challenge_files_dir: &Path) -> BTreeSet<String> {
    let manifest = load_extracted_manifest(challenge_files_dir);
    let mut names = BTreeSet::new();
    for rec in manifest.archives {
        if extracted_record_files_exist(challenge_files_dir, &rec)
            && let Some(norm_arch) = normalize_rel_posix(&rec.archive_name)
        {
            names.insert(norm_arch.to_ascii_lowercase());
        }
    }
    names
}

pub fn is_path_in_extracted_dirs(rel_posix: &str, extracted_dirs_lower: &BTreeSet<String>) -> bool {
    if extracted_dirs_lower.is_empty() {
        return false;
    }
    let Some(norm) = normalize_rel_posix(rel_posix) else {
        return false;
    };
    let lower = norm.to_ascii_lowercase();
    for dir in extracted_dirs_lower {
        if lower == *dir {
            return true;
        }
        if let Some(rest) = lower.strip_prefix(dir.as_str())
            && rest.starts_with('/')
        {
            return true;
        }
    }
    false
}

pub fn auto_extract_dir(
    challenge_files_dir: &Path,
    config: &ExtractConfig,
) -> CtfResult<AutoExtractReport> {
    let mut report = AutoExtractReport::default();
    if config.max_nesting_depth == 0 || !challenge_files_dir.is_dir() {
        return Ok(report);
    }

    let existing_manifest = load_extracted_manifest(challenge_files_dir);
    let mut existing_by_name: BTreeMap<String, ExtractedArchiveRecord> = BTreeMap::new();
    let mut used_target_dirs_lower: BTreeSet<String> = BTreeSet::new();
    for rec in existing_manifest.archives {
        if let Some(norm_dir) = normalize_rel_posix(&rec.extracted_dir) {
            used_target_dirs_lower.insert(norm_dir.to_ascii_lowercase());
        }
        existing_by_name.insert(rec.archive_name.clone(), rec);
    }

    let read_dir = fs::read_dir(challenge_files_dir).map_err(|err| {
        CtfError::io(
            format!(
                "reading challenge files directory {}",
                challenge_files_dir.display()
            ),
            err,
        )
    })?;

    let mut top_level_paths: Vec<PathBuf> = Vec::new();
    for de in read_dir.flatten() {
        top_level_paths.push(de.path());
    }
    top_level_paths.sort();

    let mut next_records: BTreeMap<String, ExtractedArchiveRecord> = existing_by_name.clone();
    let mut present_files: BTreeSet<String> = BTreeSet::new();
    let mut manifest_dirty = false;

    for path in top_level_paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(archive_name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned)
        else {
            continue;
        };
        if archive_name == "README.md"
            || archive_name == "triage.json"
            || is_extracted_metadata_or_staging(&archive_name)
            || (archive_name.starts_with('.') && archive_name.ends_with(".part"))
            || archive_name.starts_with(".ctf_tmp_")
        {
            continue;
        }
        present_files.insert(archive_name.clone());

        let Some(kind) = detect_extractable_archive(&path, &archive_name) else {
            continue;
        };

        if kind == ExtractArchiveKind::Unsupported {
            let msg = format!("skipped unsupported archive format: {archive_name}");
            report.warnings.push(msg.clone());
            report.skipped = report.skipped.saturating_add(1);
            report.outcomes.push(ArchiveExtractOutcome {
                archive_name,
                status: ArchiveExtractStatus::SkippedUnsupported,
                extracted_dir: None,
                extracted_files: 0,
                warnings: vec![msg],
            });
            continue;
        }

        let archive_blake3 = match compute_file_blake3(&path) {
            Ok(h) => h,
            Err(err) => {
                let msg = format!("failed hashing archive {archive_name}: {err}");
                report.warnings.push(msg.clone());
                report.skipped = report.skipped.saturating_add(1);
                report.outcomes.push(ArchiveExtractOutcome {
                    archive_name,
                    status: ArchiveExtractStatus::SkippedUnsafe(msg),
                    extracted_dir: None,
                    extracted_files: 0,
                    warnings: Vec::new(),
                });
                continue;
            }
        };

        if let Some(prev) = existing_by_name.get(&archive_name)
            && prev.archive_blake3.eq_ignore_ascii_case(&archive_blake3)
            && extracted_record_files_exist(challenge_files_dir, prev)
            && let Some(prev_dir) = normalize_rel_posix(&prev.extracted_dir)
        {
            report.already_extracted = report.already_extracted.saturating_add(1);
            report.outcomes.push(ArchiveExtractOutcome {
                archive_name,
                status: ArchiveExtractStatus::AlreadyExtracted,
                extracted_dir: Some(prev_dir),
                extracted_files: prev.extracted_rel_paths.len(),
                warnings: Vec::new(),
            });
            continue;
        }

        let reused_target = existing_by_name
            .get(&archive_name)
            .and_then(|r| safe_extracted_subdir_rel(&r.extracted_dir));
        let target_rel = match reused_target {
            Some(existing_rel) => existing_rel,
            None => allocate_target_extracted_dir(&archive_name, &used_target_dirs_lower),
        };

        let outcome = extract_single_archive(
            challenge_files_dir,
            &path,
            &archive_name,
            meta.len(),
            kind,
            &target_rel,
            config,
        );

        match outcome {
            Ok((extracted_rel_paths, warnings)) => {
                if extracted_rel_paths.is_empty() {
                    if let Some(stale) = next_records.remove(&archive_name) {
                        remove_stale_extracted_dir(challenge_files_dir, &stale.extracted_dir);
                        manifest_dirty = true;
                    }
                    report.skipped = report.skipped.saturating_add(1);
                    report.warnings.extend(warnings.iter().cloned());
                    report.outcomes.push(ArchiveExtractOutcome {
                        archive_name,
                        status: ArchiveExtractStatus::SkippedEmpty,
                        extracted_dir: None,
                        extracted_files: 0,
                        warnings,
                    });
                    continue;
                }
                let file_count = extracted_rel_paths.len();
                used_target_dirs_lower.insert(target_rel.to_ascii_lowercase());
                next_records.insert(
                    archive_name.clone(),
                    ExtractedArchiveRecord {
                        archive_name: archive_name.clone(),
                        archive_blake3,
                        extracted_rel_paths,
                        extracted_dir: target_rel.clone(),
                    },
                );
                manifest_dirty = true;
                report.newly_extracted = report.newly_extracted.saturating_add(1);
                report.warnings.extend(warnings.iter().cloned());
                report.outcomes.push(ArchiveExtractOutcome {
                    archive_name,
                    status: ArchiveExtractStatus::Extracted,
                    extracted_dir: Some(target_rel),
                    extracted_files: file_count,
                    warnings,
                });
            }
            Err((status, warnings)) => {
                if let Some(stale) = next_records.remove(&archive_name) {
                    remove_stale_extracted_dir(challenge_files_dir, &stale.extracted_dir);
                    manifest_dirty = true;
                }
                report.skipped = report.skipped.saturating_add(1);
                report.warnings.extend(warnings.iter().cloned());
                report.outcomes.push(ArchiveExtractOutcome {
                    archive_name,
                    status,
                    extracted_dir: None,
                    extracted_files: 0,
                    warnings,
                });
            }
        }
    }

    let deleted_names: Vec<String> = next_records
        .keys()
        .filter(|name| !present_files.contains(*name))
        .cloned()
        .collect();
    for deleted_name in deleted_names {
        if let Some(stale) = next_records.remove(&deleted_name) {
            remove_stale_extracted_dir(challenge_files_dir, &stale.extracted_dir);
            manifest_dirty = true;
        }
    }

    if manifest_dirty {
        let manifest = ExtractedManifest {
            schema_version: EXTRACT_MANIFEST_VERSION,
            archives: next_records.into_values().collect(),
        };
        let payload = serde_json::to_string_pretty(&manifest)?;
        let marker_path = challenge_files_dir.join(EXTRACTED_MARKER_FILE);
        AtomicFile::write_atomic_with_policy(
            &marker_path,
            payload.as_bytes(),
            MODE_PUBLIC,
            SyncPolicy::AtomicNoSync,
        )?;
    }

    Ok(report)
}

type ExtractFilesOutcome = Result<(Vec<String>, Vec<String>), (ArchiveExtractStatus, Vec<String>)>;

fn extract_single_archive(
    challenge_files_dir: &Path,
    archive_path: &Path,
    archive_name: &str,
    archive_size: u64,
    kind: ExtractArchiveKind,
    target_rel: &str,
    config: &ExtractConfig,
) -> ExtractFilesOutcome {
    let staging = tempfile::Builder::new()
        .prefix(EXTRACT_STAGING_PREFIX)
        .tempdir_in(challenge_files_dir)
        .map_err(|err| {
            let msg = format!("failed creating extract staging dir for {archive_name}: {err}");
            (
                ArchiveExtractStatus::SkippedUnsafe(msg.clone()),
                vec![msg],
            )
        })?;

    let stage_root = staging.path().join("root");
    fs::create_dir(&stage_root).map_err(|err| {
        let msg = format!("failed creating staging root for {archive_name}: {err}");
        (
            ArchiveExtractStatus::SkippedUnsafe(msg.clone()),
            vec![msg],
        )
    })?;

    let mut warnings = Vec::new();
    let extract_result = panic::catch_unwind(AssertUnwindSafe(|| match kind {
        ExtractArchiveKind::Zip => {
            extract_zip_into(&stage_root, archive_path, archive_size, config, &mut warnings)
        }
        ExtractArchiveKind::Tar => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            extract_tar_into(
                &stage_root,
                BufReader::with_capacity(COPY_BUF_BYTES, file),
                archive_size,
                kind.is_compressed(),
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::TarGz => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let decoder = MultiGzDecoder::new(BufReader::with_capacity(COPY_BUF_BYTES, file));
            extract_tar_into(
                &stage_root,
                decoder,
                archive_size,
                kind.is_compressed(),
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::TarXz => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let decoder = XzReader::new_mem_limit(
                BufReader::with_capacity(COPY_BUF_BYTES, file),
                true,
                XZ_EXTRACT_MEM_LIMIT_KB,
            );
            extract_tar_into(
                &stage_root,
                decoder,
                archive_size,
                kind.is_compressed(),
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::TarZst => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let mut decoder =
                zstd::stream::read::Decoder::new(BufReader::with_capacity(COPY_BUF_BYTES, file))
                    .map_err(|err| ExtractAbort::Io(format!("zstd init {archive_name}: {err}")))?;
            decoder
                .window_log_max(ZSTD_WINDOW_LOG_MAX)
                .map_err(|err| ExtractAbort::Io(format!("zstd window_log_max {archive_name}: {err}")))?;
            extract_tar_into(
                &stage_root,
                decoder,
                archive_size,
                kind.is_compressed(),
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::SingleGz => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let decoder = MultiGzDecoder::new(BufReader::with_capacity(COPY_BUF_BYTES, file));
            extract_single_compressed_into(
                &stage_root,
                archive_name,
                decoder,
                archive_size,
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::SingleXz => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let decoder = XzReader::new_mem_limit(
                BufReader::with_capacity(COPY_BUF_BYTES, file),
                true,
                XZ_EXTRACT_MEM_LIMIT_KB,
            );
            extract_single_compressed_into(
                &stage_root,
                archive_name,
                decoder,
                archive_size,
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::SingleZst => {
            let file = File::open(archive_path)
                .map_err(|err| ExtractAbort::Io(format!("opening {archive_name}: {err}")))?;
            let mut decoder =
                zstd::stream::read::Decoder::new(BufReader::with_capacity(COPY_BUF_BYTES, file))
                    .map_err(|err| ExtractAbort::Io(format!("zstd init {archive_name}: {err}")))?;
            decoder
                .window_log_max(ZSTD_WINDOW_LOG_MAX)
                .map_err(|err| ExtractAbort::Io(format!("zstd window_log_max {archive_name}: {err}")))?;
            extract_single_compressed_into(
                &stage_root,
                archive_name,
                decoder,
                archive_size,
                config,
                &mut warnings,
            )
        }
        ExtractArchiveKind::Unsupported => {
            Err(ExtractAbort::Io(format!("unsupported archive format: {archive_name}")))
        }
    }));

    let extracted_count = match extract_result {
        Ok(Ok(count)) => count,
        Ok(Err(ExtractAbort::Encrypted)) => {
            warnings.push(format!(
                "skipped auto-extract for encrypted zip {archive_name}"
            ));
            return Err((ArchiveExtractStatus::SkippedEncrypted, warnings));
        }
        Ok(Err(ExtractAbort::Unsafe(reason))) => {
            warnings.push(format!(
                "skipped auto-extract for unsafe archive {archive_name}: {reason}"
            ));
            return Err((ArchiveExtractStatus::SkippedUnsafe(reason), warnings));
        }
        Ok(Err(ExtractAbort::Bomb(reason))) => {
            warnings.push(format!(
                "skipped auto-extract for archive bomb {archive_name}: {reason}"
            ));
            return Err((ArchiveExtractStatus::SkippedBomb(reason), warnings));
        }
        Ok(Err(ExtractAbort::Oversized)) => {
            warnings.push(format!(
                "skipped auto-extract for oversized archive {archive_name}"
            ));
            return Err((ArchiveExtractStatus::SkippedOversized, warnings));
        }
        Ok(Err(ExtractAbort::Io(reason))) => {
            warnings.push(format!("auto-extract failed for {archive_name}: {reason}"));
            return Err((ArchiveExtractStatus::SkippedUnsafe(reason), warnings));
        }
        Err(_) => {
            let msg = format!("archive extractor panicked on {archive_name}");
            warnings.push(msg.clone());
            return Err((ArchiveExtractStatus::SkippedUnsafe(msg), warnings));
        }
    };

    if extracted_count == 0 {
        return Ok((Vec::new(), warnings));
    }

    let source_dir = strip_single_top_dir(&stage_root);

    let extracted_parent = challenge_files_dir.join(EXTRACTED_SUBDIR_NAME);
    ensure_dir_mode(&extracted_parent, MODE_DIR_PUBLIC).map_err(|err| {
        let msg = format!("failed creating extracted directory: {err}");
        warnings.push(msg.clone());
        (ArchiveExtractStatus::SkippedUnsafe(msg), warnings.clone())
    })?;

    let target_dir = challenge_files_dir.join(target_rel);
    let backup_dir = staging.path().join("previous_backup");
    let had_previous = match fs::symlink_metadata(&target_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let msg = format!(
                    "refusing to overwrite symlink extract target {}",
                    target_dir.display()
                );
                warnings.push(msg.clone());
                return Err((ArchiveExtractStatus::SkippedUnsafe(msg), warnings));
            }
            fs::rename(&target_dir, &backup_dir).map_err(|err| {
                let msg = format!(
                    "failed moving prior extracted dir {}: {err}",
                    target_dir.display()
                );
                warnings.push(msg.clone());
                (ArchiveExtractStatus::SkippedUnsafe(msg), warnings.clone())
            })?;
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            let msg = format!("stat extract target {}: {err}", target_dir.display());
            warnings.push(msg.clone());
            return Err((ArchiveExtractStatus::SkippedUnsafe(msg), warnings));
        }
    };

    if let Err(err) = fs::rename(&source_dir, &target_dir) {
        if had_previous {
            let _ = fs::rename(&backup_dir, &target_dir);
        }
        let msg = format!(
            "failed moving extracted archive {archive_name} into {}: {err}",
            target_dir.display()
        );
        warnings.push(msg.clone());
        return Err((ArchiveExtractStatus::SkippedUnsafe(msg), warnings));
    }

    let mut rel_paths = Vec::new();
    collect_extracted_rel_paths(challenge_files_dir, &target_dir, &mut rel_paths);
    rel_paths.sort();

    for rel in &rel_paths {
        if looks_like_nested_archive(rel) {
            warnings.push(format!("nested_archive_detected: {rel}"));
        }
    }

    Ok((rel_paths, warnings))
}

fn extract_single_compressed_into<R: Read>(
    stage_root: &Path,
    archive_name: &str,
    reader: R,
    archive_size: u64,
    config: &ExtractConfig,
    warnings: &mut Vec<String>,
) -> Result<usize, ExtractAbort> {
    let lower = archive_name.to_ascii_lowercase();
    let stripped = if (lower.ends_with(".gz") || lower.ends_with(".xz")) && archive_name.len() > 3
    {
        archive_name.get(..archive_name.len().saturating_sub(3))
    } else if lower.ends_with(".zst") && archive_name.len() > 4 {
        archive_name.get(..archive_name.len().saturating_sub(4))
    } else {
        None
    };
    let out_name = stripped
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("decompressed");
    let rel_path = validate_archive_rel_path(out_name).map_err(ExtractAbort::Unsafe)?;

    let ratio_cap = archive_size
        .saturating_mul(config.max_ratio)
        .max(RATIO_MIN_UNCOMPRESSED_FLOOR);
    let size_cap = config.max_single_file_bytes.min(config.max_total_bytes);
    let effective_limit = size_cap.min(ratio_cap);
    let mut bounded = ExtractLimitReader::new(reader, effective_limit);

    let written = match write_staged_file(stage_root, &rel_path, &mut bounded, None, effective_limit) {
        Ok(w) => w,
        Err(ExtractAbort::Bomb(msg)) => {
            if size_cap < ratio_cap {
                warnings.push(format!(
                    "skipped oversized single compressed file {archive_name} (exceeds {size_cap} bytes)"
                ));
                return Err(ExtractAbort::Oversized);
            }
            return Err(ExtractAbort::Bomb(msg));
        }
        Err(other) => return Err(other),
    };
    if is_ratio_bomb(written, archive_size, config.max_ratio) {
        return Err(ExtractAbort::Bomb(format!(
            "compressed file {archive_name} exceeded ratio cap ({written} / {archive_size})"
        )));
    }
    Ok(1)
}

fn extract_zip_into(
    stage_root: &Path,
    archive_path: &Path,
    archive_size: u64,
    config: &ExtractConfig,
    warnings: &mut Vec<String>,
) -> Result<usize, ExtractAbort> {
    let file = File::open(archive_path)
        .map_err(|err| ExtractAbort::Io(format!("opening zip: {err}")))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|err| ExtractAbort::Io(format!("invalid zip archive: {err}")))?;

    let entry_count = archive.len();
    let mut file_indices: Vec<(usize, PathBuf, Option<u32>, u64, u64)> = Vec::new();
    let mut seen_lower_paths: BTreeSet<String> = BTreeSet::new();
    let mut oversized_skipped = 0usize;

    for idx in 0..entry_count {
        let raw = archive
            .by_index_raw(idx)
            .map_err(|err| ExtractAbort::Io(format!("reading zip entry {idx}: {err}")))?;

        if raw.encrypted() {
            return Err(ExtractAbort::Encrypted);
        }

        let raw_name = raw
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| format!("entry_{idx}"));

        if raw.is_symlink() || is_special_unix_mode(raw.unix_mode()) {
            warnings.push(format!("skipped non-regular zip entry {raw_name}"));
            continue;
        }

        if raw.is_dir() {
            if has_unsafe_zip_dir_path(&raw_name) {
                return Err(ExtractAbort::Unsafe(format!(
                    "unsafe directory path in zip: {raw_name}"
                )));
            }
            continue;
        }

        let validated = validate_archive_rel_path(&raw_name).map_err(ExtractAbort::Unsafe)?;
        if let Some(norm) = path_to_posix_rel(&validated)
            && !seen_lower_paths.insert(norm.to_ascii_lowercase())
        {
            warnings.push(format!("case-colliding duplicate archive entry: {raw_name}"));
        }

        if file_indices.len() >= config.max_files {
            return Err(ExtractAbort::Bomb(format!(
                "zip exceeds max file count ({})",
                config.max_files
            )));
        }

        let declared_size = raw.size();
        let compressed_size = raw.compressed_size();
        if is_ratio_bomb(declared_size, compressed_size, config.max_ratio) {
            return Err(ExtractAbort::Bomb(format!(
                "zip entry {raw_name} exceeds compression ratio limit ({declared_size} / {compressed_size})"
            )));
        }
        if declared_size > config.max_single_file_bytes {
            oversized_skipped = oversized_skipped.saturating_add(1);
            warnings.push(format!(
                "skipped oversized zip entry {raw_name} ({declared_size} > {} bytes)",
                config.max_single_file_bytes
            ));
            continue;
        }

        file_indices.push((idx, validated, raw.unix_mode(), declared_size, compressed_size));
    }

    if file_indices.is_empty() && oversized_skipped > 0 {
        return Err(ExtractAbort::Oversized);
    }

    let mut total_written = 0u64;
    let mut files_extracted = 0usize;

    for (idx, rel_path, unix_mode, _declared_size, compressed_size) in file_indices {
        let mut entry = archive
            .by_index(idx)
            .map_err(|err| ExtractAbort::Io(format!("decompressing zip entry {idx}: {err}")))?;

        let entry_ratio_cap = compressed_size
            .saturating_mul(config.max_ratio)
            .max(RATIO_MIN_UNCOMPRESSED_FLOOR);
        let entry_limit = config
            .max_single_file_bytes
            .min(entry_ratio_cap)
            .min(config.max_total_bytes.saturating_sub(total_written));

        let written = write_staged_file(
            stage_root,
            &rel_path,
            &mut entry,
            unix_mode,
            entry_limit,
        )?;
        total_written = total_written.saturating_add(written);
        if total_written > config.max_total_bytes {
            return Err(ExtractAbort::Bomb(format!(
                "zip exceeded total extraction cap ({})",
                config.max_total_bytes
            )));
        }
        if is_ratio_bomb(total_written, archive_size, config.max_ratio) {
            return Err(ExtractAbort::Bomb(format!(
                "zip exceeded aggregate compression ratio cap ({total_written} / {archive_size})"
            )));
        }
        files_extracted = files_extracted.saturating_add(1);
    }

    Ok(files_extracted)
}

fn extract_tar_into<R: Read>(
    stage_root: &Path,
    reader: R,
    archive_size: u64,
    is_compressed: bool,
    config: &ExtractConfig,
    warnings: &mut Vec<String>,
) -> Result<usize, ExtractAbort> {
    let tar_overhead = u64::try_from(config.max_files)
        .unwrap_or(512)
        .saturating_mul(2048)
        .saturating_add(64 * 1024);
    let stream_limit = if is_compressed {
        archive_size
            .saturating_mul(config.max_ratio)
            .max(RATIO_MIN_UNCOMPRESSED_FLOOR.saturating_mul(2))
            .min(config.max_total_bytes.saturating_add(tar_overhead))
    } else {
        config.max_total_bytes.saturating_add(tar_overhead)
    };

    let bounded = ExtractLimitReader::new(reader, stream_limit);
    let mut archive = tar::Archive::new(bounded);
    let entries = archive
        .entries()
        .map_err(|err| ExtractAbort::Io(format!("reading tar entries: {err}")))?;

    let mut total_written = 0u64;
    let mut files_extracted = 0usize;
    let mut oversized_skipped = 0usize;
    let mut seen_lower_paths: BTreeSet<String> = BTreeSet::new();
    let mut headers_seen = 0usize;
    let max_headers = config.max_files.saturating_mul(8).max(64);

    for entry_res in entries {
        if headers_seen >= max_headers {
            return Err(ExtractAbort::Bomb(format!(
                "tar exceeded header limit ({max_headers})"
            )));
        }
        headers_seen = headers_seen.saturating_add(1);

        let mut entry = match entry_res {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                return Err(ExtractAbort::Bomb(format!(
                    "tar stream exceeded decompression cap: {err}"
                )));
            }
            Err(err) => {
                return Err(ExtractAbort::Io(format!("reading tar entry: {err}")));
            }
        };

        let entry_type = entry.header().entry_type();
        let raw_path = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(err) => {
                return Err(ExtractAbort::Unsafe(format!("invalid tar path: {err}")));
            }
        };

        if entry_type.is_symlink()
            || entry_type.is_hard_link()
            || entry_type.is_character_special()
            || entry_type.is_block_special()
            || entry_type.is_fifo()
        {
            warnings.push(format!("skipped non-regular tar entry {raw_path}"));
            continue;
        }

        if entry_type.is_dir() {
            if has_unsafe_zip_dir_path(&raw_path) {
                return Err(ExtractAbort::Unsafe(format!(
                    "unsafe directory path in tar: {raw_path}"
                )));
            }
            continue;
        }

        if !entry_type.is_file() {
            continue;
        }

        let rel_path = validate_archive_rel_path(&raw_path).map_err(ExtractAbort::Unsafe)?;
        if let Some(norm) = path_to_posix_rel(&rel_path)
            && !seen_lower_paths.insert(norm.to_ascii_lowercase())
        {
            warnings.push(format!("case-colliding duplicate archive entry: {raw_path}"));
        }

        if files_extracted >= config.max_files {
            return Err(ExtractAbort::Bomb(format!(
                "tar exceeds max file count ({})",
                config.max_files
            )));
        }

        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > config.max_single_file_bytes {
            if is_compressed && is_ratio_bomb(declared_size, archive_size, config.max_ratio) {
                return Err(ExtractAbort::Bomb(format!(
                    "tar entry {raw_path} exceeds compression ratio cap ({declared_size} / {archive_size})"
                )));
            }
            oversized_skipped = oversized_skipped.saturating_add(1);
            warnings.push(format!(
                "skipped oversized tar entry {raw_path} ({declared_size} > {} bytes)",
                config.max_single_file_bytes
            ));
            continue;
        }

        let remaining_total = config.max_total_bytes.saturating_sub(total_written);
        if declared_size > remaining_total {
            return Err(ExtractAbort::Bomb(format!(
                "tar exceeded total extraction cap ({})",
                config.max_total_bytes
            )));
        }

        let unix_mode = entry.header().mode().ok();
        let entry_limit = config.max_single_file_bytes.min(remaining_total);
        let written = write_staged_file(
            stage_root,
            &rel_path,
            &mut entry,
            unix_mode,
            entry_limit,
        )?;

        total_written = total_written.saturating_add(written);
        if is_compressed && is_ratio_bomb(total_written, archive_size, config.max_ratio) {
            return Err(ExtractAbort::Bomb(format!(
                "tar exceeded compression ratio cap ({total_written} / {archive_size})"
            )));
        }
        files_extracted = files_extracted.saturating_add(1);
    }

    if files_extracted == 0 && oversized_skipped > 0 {
        return Err(ExtractAbort::Oversized);
    }

    Ok(files_extracted)
}

fn write_staged_file<R: Read>(
    stage_root: &Path,
    rel_path: &Path,
    reader: &mut R,
    unix_mode: Option<u32>,
    max_bytes: u64,
) -> Result<u64, ExtractAbort> {
    let mut current = stage_root.to_path_buf();
    let comps: Vec<&std::ffi::OsStr> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    let Some((file_name, parent_segs)) = comps.split_last() else {
        return Err(ExtractAbort::Unsafe(String::from("empty relative path")));
    };

    for seg in parent_segs {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ExtractAbort::Unsafe(format!(
                        "unsafe parent component in staging: {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .map_err(|e| ExtractAbort::Io(format!("creating staging dir: {e}")))?;
            }
            Err(err) => {
                return Err(ExtractAbort::Io(format!("stat staging dir: {err}")));
            }
        }
    }

    let dest_path = current.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&dest_path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(ExtractAbort::Unsafe(format!(
                "conflicting staging target: {}",
                dest_path.display()
            )));
        }
        fs::remove_file(&dest_path)
            .map_err(|e| ExtractAbort::Io(format!("replacing duplicate staged entry: {e}")))?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(MODE_PUBLIC);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut out_file = opts
        .open(&dest_path)
        .map_err(|e| ExtractAbort::Io(format!("creating staged file: {e}")))?;

    let mut buf = [0u8; COPY_BUF_BYTES];
    let mut head_magic = [0u8; 4];
    let mut head_len = 0usize;
    let mut written = 0u64;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                return Err(ExtractAbort::Bomb(format!(
                    "decompression cap exceeded while extracting: {err}"
                )));
            }
            Err(err) => {
                return Err(ExtractAbort::Io(format!("reading archive entry: {err}")));
            }
        };
        if n == 0 {
            break;
        }
        let next = written.saturating_add(n as u64);
        if next > max_bytes {
            return Err(ExtractAbort::Bomb(format!(
                "extracted file exceeded {} byte cap",
                max_bytes
            )));
        }
        let Some(chunk) = buf.get(..n) else {
            break;
        };
        if head_len < head_magic.len() {
            let need = head_magic.len().saturating_sub(head_len).min(chunk.len());
            if let (Some(dst), Some(src)) = (
                head_magic.get_mut(head_len..head_len.saturating_add(need)),
                chunk.get(..need),
            ) {
                dst.copy_from_slice(src);
                head_len = head_len.saturating_add(need);
            }
        }
        out_file
            .write_all(chunk)
            .map_err(|e| ExtractAbort::Io(format!("writing staged file: {e}")))?;
        written = next;
    }

    out_file
        .flush()
        .map_err(|e| ExtractAbort::Io(format!("flushing staged file: {e}")))?;

    #[cfg(unix)]
    {
        let is_exec = match unix_mode {
            Some(m) => (m & 0o111) != 0,
            None => {
                (head_len >= 4 && head_magic == *b"\x7fELF")
                    || (head_len >= 2 && head_magic.get(..2) == Some(b"#!".as_slice()))
            }
        };
        let target_mode = if is_exec { MODE_EXEC } else { MODE_PUBLIC };
        let _ = out_file.set_permissions(fs::Permissions::from_mode(target_mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (unix_mode, head_magic, head_len, MODE_EXEC);
    }

    Ok(written)
}

fn remove_stale_extracted_dir(challenge_files_dir: &Path, rel_dir: &str) {
    let Some(safe_rel) = safe_extracted_subdir_rel(rel_dir) else {
        return;
    };
    let abs = challenge_files_dir.join(safe_rel);
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        let _ = fs::remove_dir_all(&abs);
    }
}

fn looks_like_nested_archive(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if is_non_archive_zip_container(&lower) {
        return false;
    }
    lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".tzst")
        || lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".7z")
        || lower.ends_with(".rar")
        || lower.ends_with(".gz")
        || lower.ends_with(".xz")
        || lower.ends_with(".zst")
        || lower.ends_with(".bz2")
}

fn strip_single_top_dir(stage_root: &Path) -> PathBuf {
    let Ok(read_dir) = fs::read_dir(stage_root) else {
        return stage_root.to_path_buf();
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "__MACOSX"
            || name.eq_ignore_ascii_case(".DS_Store")
            || name.eq_ignore_ascii_case("Thumbs.db")
        {
            continue;
        }
        candidates.push(path);
    }
    if candidates.len() == 1
        && let Some(only) = candidates.into_iter().next()
        && let Ok(meta) = fs::symlink_metadata(&only)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        return only;
    }
    stage_root.to_path_buf()
}

fn collect_extracted_rel_paths(challenge_files_dir: &Path, dir: &Path, out: &mut Vec<String>) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file()
                && let Ok(stripped) = path.strip_prefix(challenge_files_dir)
                && let Some(rel) = path_to_posix_rel(stripped)
            {
                out.push(rel);
            }
        }
    }
}

fn detect_extractable_archive(path: &Path, file_name: &str) -> Option<ExtractArchiveKind> {
    let lower = file_name.to_ascii_lowercase();
    if is_non_archive_zip_container(&lower) {
        return None;
    }
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        return Some(ExtractArchiveKind::TarZst);
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Some(ExtractArchiveKind::TarGz);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        return Some(ExtractArchiveKind::TarXz);
    }
    if lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".7z")
        || lower.ends_with(".rar")
        || lower.ends_with(".bz2")
    {
        return Some(ExtractArchiveKind::Unsupported);
    }
    if lower.ends_with(".tar") {
        return Some(ExtractArchiveKind::Tar);
    }
    if lower.ends_with(".zip") {
        return Some(ExtractArchiveKind::Zip);
    }
    if lower.ends_with(".gz") {
        return Some(ExtractArchiveKind::SingleGz);
    }
    if lower.ends_with(".xz") {
        return Some(ExtractArchiveKind::SingleXz);
    }
    if lower.ends_with(".zst") {
        return Some(ExtractArchiveKind::SingleZst);
    }

    let mut file = File::open(path).ok()?;
    let mut header = [0u8; 512];
    let n = file.read(&mut header).ok()?;
    let slice = header.get(..n)?;
    if slice.starts_with(b"PK\x03\x04") || slice.starts_with(b"PK\x05\x06") {
        return Some(ExtractArchiveKind::Zip);
    }
    if matches!(slice.get(257..262), Some(b"ustar")) {
        return Some(ExtractArchiveKind::Tar);
    }
    if slice.starts_with(b"7z\xbc\xaf\x27\x1c")
        || slice.starts_with(b"Rar!\x1a\x07")
        || slice.starts_with(b"BZh")
    {
        return Some(ExtractArchiveKind::Unsupported);
    }
    None
}

fn archive_stem(archive_name: &str) -> String {
    let lower = archive_name.to_ascii_lowercase();
    let stripped = if lower.ends_with(".tar.zst") && archive_name.len() > 8 {
        archive_name.get(..archive_name.len().saturating_sub(8))
    } else if (lower.ends_with(".tar.gz") || lower.ends_with(".tar.xz"))
        && archive_name.len() > 7
    {
        archive_name.get(..archive_name.len().saturating_sub(7))
    } else if lower.ends_with(".tzst") && archive_name.len() > 5 {
        archive_name.get(..archive_name.len().saturating_sub(5))
    } else if (lower.ends_with(".tgz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
        || lower.ends_with(".zst"))
        && archive_name.len() > 4
    {
        archive_name.get(..archive_name.len().saturating_sub(4))
    } else if (lower.ends_with(".gz") || lower.ends_with(".xz")) && archive_name.len() > 3 {
        archive_name.get(..archive_name.len().saturating_sub(3))
    } else {
        Some(archive_name)
    };
    let raw = stripped.unwrap_or(archive_name).trim();
    let clean = sanitize_dir_name(raw);
    if clean.is_empty() || clean == "." || clean == ".." {
        String::from("archive")
    } else {
        clean
    }
}

fn allocate_target_extracted_dir(
    archive_name: &str,
    used_dirs_lower: &BTreeSet<String>,
) -> String {
    let stem = archive_stem(archive_name);
    let base = format!("{EXTRACTED_SUBDIR_NAME}/{stem}");
    if !used_dirs_lower.contains(&base.to_ascii_lowercase()) {
        return base;
    }
    for idx in 2u32..=10_000 {
        let candidate = format!("{EXTRACTED_SUBDIR_NAME}/{stem}_{idx}");
        if !used_dirs_lower.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
    let digest = blake3::hash(archive_name.as_bytes()).to_hex();
    let short = digest.as_str().get(..8).unwrap_or("00000000");
    format!("{EXTRACTED_SUBDIR_NAME}/{stem}_{short}")
}

fn safe_extracted_subdir_rel(raw: &str) -> Option<String> {
    let norm = normalize_rel_posix(raw)?;
    let prefix = format!("{EXTRACTED_SUBDIR_NAME}/");
    if norm.starts_with(&prefix) && norm.len() > prefix.len() {
        Some(norm)
    } else {
        None
    }
}

fn is_special_unix_mode(unix_mode: Option<u32>) -> bool {
    let Some(mode) = unix_mode else {
        return false;
    };
    let file_type = mode & 0o170000;
    file_type != 0 && file_type != 0o100000 && file_type != 0o040000
}

fn is_unsafe_path_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn has_unsafe_zip_dir_path(raw: &str) -> bool {
    if raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.chars().any(is_unsafe_path_char)
    {
        return true;
    }
    raw.split(['/', '\\'])
        .any(|seg| seg == ".." || seg.contains(':'))
}

fn validate_archive_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(String::from("empty entry path"));
    }
    if raw.contains('\0') {
        return Err(String::from("NUL byte in entry path"));
    }
    if raw.chars().any(is_unsafe_path_char) {
        return Err(format!("control or bidi character rejected in path: {raw}"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute path rejected: {raw}"));
    }
    let normalized = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("parent traversal rejected: {raw}"));
        }
        if seg.contains(':') {
            return Err(format!("drive or ADS colon rejected in segment: {raw}"));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("empty normalized entry path: {raw}"));
    }
    Ok(out)
}

fn is_ratio_bomb(uncompressed: u64, compressed: u64, max_ratio: u64) -> bool {
    if uncompressed <= RATIO_MIN_UNCOMPRESSED_FLOOR {
        return false;
    }
    if compressed == 0 {
        return true;
    }
    uncompressed / compressed > max_ratio
}

fn normalize_rel_posix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return None;
    }
    path_to_posix_rel(Path::new(&trimmed))
}

fn path_to_posix_rel(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if !s.is_empty() {
                    parts.push(s.into_owned());
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

struct ExtractLimitReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> ExtractLimitReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for ExtractLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "archive decompression exceeded safety cap",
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Cursor;
    use tempfile::tempdir;

    fn make_tar_gz(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, *name, *data)?;
            }
            builder.finish()?;
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf)?;
        Ok(gz.finish()?)
    }

    #[test]
    fn single_root_stripping_and_idempotent_repull() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let tgz = make_tar_gz(&[
            ("my_chall/Dockerfile", b"FROM ubuntu:22.04\n"),
            ("my_chall/src/app.py", b"print('hi')\n"),
        ])?;
        fs::write(dir.path().join("dist.tar.gz"), &tgz)?;

        let first = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert_eq!(first.newly_extracted, 1);
        assert_eq!(first.already_extracted, 0);
        assert!(!dir.path().join(".ctf").exists());
        assert!(dir.path().join(EXTRACTED_MARKER_FILE).is_file());
        assert!(dir.path().join("extracted/dist/Dockerfile").is_file());
        assert!(dir.path().join("extracted/dist/src/app.py").is_file());
        assert!(!dir.path().join("extracted/dist/my_chall").exists());

        let second = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert_eq!(second.newly_extracted, 0);
        assert_eq!(second.already_extracted, 1);
        assert_eq!(
            second.outcomes.first().map(|o| &o.status),
            Some(&ArchiveExtractStatus::AlreadyExtracted)
        );
        Ok(())
    }

    #[test]
    fn zip_slip_rejected_and_staging_cleaned() -> Result<(), Box<dyn std::error::Error>> {
        let outer = tempdir()?;
        let chall = outer.path().join("challenge");
        fs::create_dir_all(&chall)?;

        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("../pwned.txt", opts)?;
            zw.write_all(b"evil")?;
            zw.finish()?;
        }
        fs::write(chall.join("evil.zip"), zip_buf.into_inner())?;

        let report = auto_extract_dir(&chall, &ExtractConfig::default())?;
        assert_eq!(report.newly_extracted, 0);
        assert_eq!(report.skipped, 1);
        assert!(matches!(
            report.outcomes.first().map(|o| &o.status),
            Some(ArchiveExtractStatus::SkippedUnsafe(_))
        ));
        assert!(!outer.path().join("pwned.txt").exists());
        assert!(!chall.join("extracted").exists());
        let leftover_staging = fs::read_dir(&chall)?
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .any(|n| n.starts_with(EXTRACT_STAGING_PREFIX));
        assert!(!leftover_staging);
        Ok(())
    }

    #[test]
    fn bomb_caps_reject_high_ratio_and_excess_files() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            let zeros = vec![b'A'; 512 * 1024];
            zw.start_file("zeros.bin", opts)?;
            zw.write_all(&zeros)?;
            zw.finish()?;
        }
        fs::write(dir.path().join("bomb.zip"), zip_buf.into_inner())?;

        let cfg = ExtractConfig {
            max_ratio: 10,
            ..ExtractConfig::default()
        };
        let report = auto_extract_dir(dir.path(), &cfg)?;
        assert_eq!(report.newly_extracted, 0);
        assert_eq!(report.skipped, 1);
        assert!(matches!(
            report.outcomes.first().map(|o| &o.status),
            Some(ArchiveExtractStatus::SkippedBomb(_))
        ));

        let dir2 = tempdir()?;
        let tgz = make_tar_gz(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")])?;
        fs::write(dir2.path().join("many.tar.gz"), tgz)?;
        let file_cap_cfg = ExtractConfig {
            max_files: 2,
            ..ExtractConfig::default()
        };
        let report2 = auto_extract_dir(dir2.path(), &file_cap_cfg)?;
        assert_eq!(report2.newly_extracted, 0);
        assert!(matches!(
            report2.outcomes.first().map(|o| &o.status),
            Some(ArchiveExtractStatus::SkippedBomb(_))
        ));
        Ok(())
    }

    #[test]
    fn encrypted_zip_is_skipped_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("secret.txt", opts)?;
            zw.write_all(b"flag{test}")?;
            zw.finish()?;
        }
        let mut raw = zip_buf.into_inner();
        if let Some(local_pos) = raw.windows(4).position(|w| w == b"PK\x03\x04")
            && let Some(b) = raw.get_mut(local_pos + 6)
        {
            *b |= 0x01;
        }
        if let Some(central_pos) = raw.windows(4).position(|w| w == b"PK\x01\x02")
            && let Some(b) = raw.get_mut(central_pos + 8)
        {
            *b |= 0x01;
        }
        fs::write(dir.path().join("locked.zip"), raw)?;

        let report = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert_eq!(report.newly_extracted, 0);
        assert_eq!(report.skipped, 1);
        assert_eq!(
            report.outcomes.first().map(|o| &o.status),
            Some(&ArchiveExtractStatus::SkippedEncrypted)
        );
        assert!(!dir.path().join("extracted").exists());
        Ok(())
    }

    #[test]
    fn tar_skips_symlinks_while_extracting_safe_files() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            link_hdr.set_cksum();
            builder.append_link(&mut link_hdr, "evil_link", "/etc/passwd")?;

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(5);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            builder.append_data(&mut file_hdr, "ok.txt", b"hello".as_slice())?;
            builder.finish()?;
        }
        fs::write(dir.path().join("mixed.tar"), tar_buf)?;

        let report = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert_eq!(report.newly_extracted, 1);
        assert!(dir.path().join("extracted/mixed/ok.txt").is_file());
        assert!(!dir.path().join("extracted/mixed/evil_link").exists());
        assert!(report.warnings.iter().any(|w| w.contains("evil_link")));
        Ok(())
    }

    #[test]
    fn windows_zip_paths_non_archive_containers_zstd_single_gz_oversized_and_unsupported()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;

        let mut win_zip = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut win_zip);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("chall_root\\src\\main.py", opts)?;
            zw.write_all(b"print(1)\n")?;
            zw.start_file(".DS_Store", opts)?;
            zw.write_all(b"mac")?;
            zw.finish()?;
        }
        let win_zip_bytes = win_zip.into_inner();
        fs::write(dir.path().join("win.zip"), &win_zip_bytes)?;
        fs::write(dir.path().join("model.pt"), &win_zip_bytes)?;
        fs::write(dir.path().join("archive.7z"), b"7z\xbc\xaf\x27\x1c\x00\x04")?;

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "inner.zip", b"PK\x05\x06".as_slice())?;
            builder.finish()?;
        }
        let mut zst_enc = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
        zst_enc.write_all(&tar_buf)?;
        let tzst_bytes = zst_enc.finish()?;
        fs::write(dir.path().join("bundle.tar.zst"), &tzst_bytes)?;

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(b"hello single gz\n")?;
        fs::write(dir.path().join("dump.txt.gz"), gz.finish()?)?;

        let report = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert_eq!(report.newly_extracted, 3);
        assert!(dir.path().join("extracted/win/src/main.py").is_file());
        assert!(!dir.path().join("extracted/model").exists());
        assert!(dir.path().join("extracted/bundle/inner.zip").is_file());
        assert!(dir.path().join("extracted/dump.txt/dump.txt").is_file());
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("nested_archive_detected"))
        );
        assert!(
            report
                .outcomes
                .iter()
                .any(|o| o.archive_name == "archive.7z"
                    && o.status == ArchiveExtractStatus::SkippedUnsupported)
        );

        let dir_ov = tempdir()?;
        let mut ov_zip = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut ov_zip);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("huge.bin", opts)?;
            zw.write_all(&vec![0x42u8; 4096])?;
            zw.start_file("small.txt", opts)?;
            zw.write_all(b"ok")?;
            zw.finish()?;
        }
        fs::write(dir_ov.path().join("mixed_size.zip"), ov_zip.into_inner())?;
        let ov_cfg = ExtractConfig {
            max_single_file_bytes: 1024,
            ..ExtractConfig::default()
        };
        let ov_rep = auto_extract_dir(dir_ov.path(), &ov_cfg)?;
        assert_eq!(ov_rep.newly_extracted, 1);
        assert!(dir_ov.path().join("extracted/mixed_size/small.txt").is_file());
        assert!(!dir_ov.path().join("extracted/mixed_size/huge.bin").exists());
        assert!(ov_rep.warnings.iter().any(|w| w.contains("skipped oversized")));

        fs::remove_file(dir.path().join("win.zip"))?;
        let pruned = auto_extract_dir(dir.path(), &ExtractConfig::default())?;
        assert!(!dir.path().join("extracted/win").exists());
        assert_eq!(pruned.already_extracted, 2);
        Ok(())
    }
}
