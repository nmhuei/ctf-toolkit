use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::validate_contained_rel_path;
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use ctf_storage::atomic::{AtomicFile, MODE_PUBLIC, SyncPolicy};
use ctf_storage::db::{PackEntry, WorkspaceDb};
use ctf_storage::locks::{LockKind, ProcessLockManager};
use ignore::WalkBuilder;
use lzma_rust2::XzReader;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const PACK_MANIFEST_REL: &str = ".ctf/pack_manifest.toml";
pub const LEGACY_PACK_MANIFEST_REL: &str = ".ctf/pack_manifest.json";
pub const DEFAULT_PACK_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_PACK_MIN_SIZE_BYTES: u64 = 50 * 1024;
pub const DEFAULT_MAX_UNPACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_WORKSPACE_UNPACK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_UNPACK_RATIO: u64 = 256;
pub const DEFAULT_ZSTD_WINDOW_LOG_MAX: u32 = 27;
const RATIO_GUARD_MIN_BYTES: u64 = 4 * 1024 * 1024;
const LEGACY_XZ_MEM_LIMIT_KB: u32 = 256 * 1024;
const STREAM_BUF_BYTES: usize = 128 * 1024;
const ZSTD_MT_MIN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const PACK_BATCH_SIZE: usize = 16;
const PACK_LOCK_TIMEOUT: Duration = Duration::from_secs(60);
const PACK_MANIFEST_VERSION: u32 = 2;

const EXCLUDED_TEXT_EXTENSIONS: [&str; 26] = [
    "py", "c", "cpp", "cc", "cxx", "h", "hpp", "java", "go", "rs", "js", "ts", "html", "css",
    "sh", "bash", "zsh", "bat", "ps1", "md", "markdown", "txt", "json", "yaml", "yml", "toml",
];

const ALREADY_COMPRESSED_EXTENSIONS: [&str; 12] = [
    "xz", "txz", "lzma", "gz", "tgz", "bz2", "tbz2", "7z", "zip", "zst", "tzst", "rar",
];

const GIANT_DISK_EXTENSIONS: [&str; 6] = ["raw", "vmdk", "img", "iso", "qcow2", "vdi"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionProfile {
    Fast,
    #[default]
    Balanced,
    Max,
}

impl CompressionProfile {
    pub const fn zstd_level(self) -> i32 {
        match self {
            Self::Fast => 3,
            Self::Balanced => 6,
            Self::Max => 19,
        }
    }

    pub const fn window_log(self) -> u32 {
        match self {
            Self::Fast => 21,
            Self::Balanced => 22,
            Self::Max => 25,
        }
    }

    pub const fn max_threads(self) -> u32 {
        match self {
            Self::Fast => 4,
            Self::Balanced => 2,
            Self::Max => 2,
        }
    }

    pub fn effective_threads(self, override_threads: Option<u32>) -> u32 {
        let cap = self.max_threads();
        match override_threads {
            Some(0) => 1,
            Some(n) => n.min(cap).max(1),
            None => {
                let avail = std::thread::available_parallelism()
                    .map(|p| u32::try_from(p.get()).unwrap_or(cap))
                    .unwrap_or(1);
                avail.min(cap).max(1)
            }
        }
    }
}

const fn default_max_workspace_unpack_bytes() -> u64 {
    DEFAULT_MAX_WORKSPACE_UNPACK_BYTES
}

const fn default_max_unpack_ratio() -> u64 {
    DEFAULT_MAX_UNPACK_RATIO
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackConfig {
    pub profile: CompressionProfile,
    pub threshold_bytes: u64,
    pub min_size_bytes: u64,
    pub max_unpack_bytes: u64,
    #[serde(default = "default_max_workspace_unpack_bytes")]
    pub max_workspace_unpack_bytes: u64,
    #[serde(default = "default_max_unpack_ratio")]
    pub max_unpack_ratio: u64,
    pub window_log_max: u32,
    pub pack_all: bool,
    pub replace_original: bool,
    pub threads: Option<u32>,
}

impl Default for PackConfig {
    fn default() -> Self {
        Self {
            profile: CompressionProfile::Balanced,
            threshold_bytes: DEFAULT_PACK_THRESHOLD_BYTES,
            min_size_bytes: DEFAULT_PACK_MIN_SIZE_BYTES,
            max_unpack_bytes: DEFAULT_MAX_UNPACK_BYTES,
            max_workspace_unpack_bytes: DEFAULT_MAX_WORKSPACE_UNPACK_BYTES,
            max_unpack_ratio: DEFAULT_MAX_UNPACK_RATIO,
            window_log_max: DEFAULT_ZSTD_WINDOW_LOG_MAX,
            pack_all: false,
            replace_original: true,
            threads: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackAction {
    Compressed,
    SkippedEmpty,
    SkippedIncompressible,
    SkippedTooLarge,
    AlreadyCompressed,
    IgnoredSmall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackFileResult {
    pub orig_rel: String,
    pub comp_rel: Option<String>,
    pub action: PackAction,
    pub codec: Option<String>,
    pub orig_size: u64,
    pub comp_size: u64,
    pub blake3_hex: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackOutcome {
    pub workspace: PathBuf,
    pub total_scanned: usize,
    pub compressed_count: usize,
    pub skipped_count: usize,
    pub kept_count: usize,
    pub original_total_bytes: u64,
    pub compressed_total_bytes: u64,
    pub saved_bytes: u64,
    pub results: Vec<PackFileResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpackOutcome {
    pub workspace: PathBuf,
    pub unpacked_files: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifestEntry {
    pub orig_rel: String,
    pub comp_rel: String,
    pub codec: String,
    pub orig_size: u64,
    pub comp_size: u64,
    pub blake3_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedManifestEntry {
    pub orig_rel: String,
    pub orig_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comp_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3_hex: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    pub version: u32,
    pub threshold_bytes: u64,
    #[serde(default)]
    pub packed: BTreeMap<String, PackManifestEntry>,
    #[serde(default)]
    pub skipped: BTreeMap<String, SkippedManifestEntry>,
}

impl Default for PackManifest {
    fn default() -> Self {
        Self {
            version: PACK_MANIFEST_VERSION,
            threshold_bytes: DEFAULT_PACK_THRESHOLD_BYTES,
            packed: BTreeMap::new(),
            skipped: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LegacyManifestJson {
    #[serde(default)]
    packed_files: BTreeMap<String, LegacyPackedEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyPackedEntry {
    original_path: Option<String>,
    compressed_path: String,
    #[serde(default)]
    original_size: u64,
    #[serde(default)]
    compressed_size: u64,
    #[serde(default)]
    sha256: Option<String>,
}

pub struct TeeBlake3Reader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
}

impl<R> TeeBlake3Reader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_read: 0,
        }
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn finalize_hex(&self) -> String {
        self.hasher.finalize().to_hex().to_string()
    }

    pub fn into_inner(self) -> (R, blake3::Hash, u64) {
        let hash = self.hasher.finalize();
        (self.inner, hash, self.bytes_read)
    }
}

impl<R: Read> Read for TeeBlake3Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0
            && let Some(slice) = buf.get(..n)
        {
            self.hasher.update(slice);
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
        }
        Ok(n)
    }
}

pub struct LimitWriter<W> {
    inner: W,
    limit: u64,
    written: u64,
    exceeded: bool,
}

impl<W> LimitWriter<W> {
    pub fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            limit,
            written: 0,
            exceeded: false,
        }
    }

    pub const fn limit(&self) -> u64 {
        self.limit
    }

    pub const fn bytes_written(&self) -> u64 {
        self.written
    }

    pub const fn is_exceeded(&self) -> bool {
        self.exceeded
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for LimitWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("output exceeded limit of {} bytes", self.limit),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct TeeDigestWriter<W> {
    inner: W,
    blake3: blake3::Hasher,
    sha256: Option<Sha256>,
}

impl<W> TeeDigestWriter<W> {
    fn new(inner: W, track_sha256: bool) -> Self {
        Self {
            inner,
            blake3: blake3::Hasher::new(),
            sha256: if track_sha256 {
                Some(Sha256::new())
            } else {
                None
            },
        }
    }

    fn finish_digests(self) -> (W, String, Option<String>) {
        let b3 = self.blake3.finalize().to_hex().to_string();
        let sha = self.sha256.map(|h| hex::encode(h.finalize()));
        (self.inner, b3, sha)
    }
}

impl<W: Write> Write for TeeDigestWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0
            && let Some(slice) = buf.get(..n)
        {
            self.blake3.update(slice);
            if let Some(ref mut sha) = self.sha256 {
                sha.update(slice);
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn load_manifest(workspace: &Path) -> CtfResult<PackManifest> {
    let toml_path = workspace.join(PACK_MANIFEST_REL);
    if toml_path.is_file() {
        let raw = fs::read_to_string(&toml_path)
            .map_err(|err| CtfError::io(format!("reading {}", toml_path.display()), err))?;
        let manifest: PackManifest = toml::from_str(&raw)?;
        return Ok(manifest);
    }

    let legacy_path = workspace.join(LEGACY_PACK_MANIFEST_REL);
    if legacy_path.is_file() {
        let raw = fs::read_to_string(&legacy_path)
            .map_err(|err| CtfError::io(format!("reading {}", legacy_path.display()), err))?;
        if let Ok(legacy) = serde_json::from_str::<LegacyManifestJson>(&raw) {
            let mut manifest = PackManifest::default();
            for (orig_key, entry) in legacy.packed_files {
                let orig_rel = entry.original_path.unwrap_or(orig_key);
                let codec = if entry.compressed_path.ends_with(".xz") {
                    String::from("xz")
                } else {
                    String::from("zstd")
                };
                manifest.packed.insert(
                    orig_rel.clone(),
                    PackManifestEntry {
                        orig_rel,
                        comp_rel: entry.compressed_path,
                        codec,
                        orig_size: entry.original_size,
                        comp_size: entry.compressed_size,
                        blake3_hex: String::new(),
                        sha256_hex: entry.sha256.filter(|s| s.len() == 64),
                        created_at: 0,
                    },
                );
            }
            return Ok(manifest);
        }
    }

    Ok(PackManifest::default())
}

pub fn save_manifest(workspace: &Path, manifest: &PackManifest) -> CtfResult<()> {
    save_manifest_with_policy(workspace, manifest, SyncPolicy::Durable)
}

fn save_manifest_with_policy(
    workspace: &Path,
    manifest: &PackManifest,
    policy: SyncPolicy,
) -> CtfResult<()> {
    let toml_path = workspace.join(PACK_MANIFEST_REL);
    let rendered = toml::to_string_pretty(manifest)?;
    AtomicFile::write_atomic_with_policy(&toml_path, rendered.as_bytes(), MODE_PUBLIC, policy)
}

fn stream_copy_buf<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<u64> {
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            writer.write_all(slice)?;
            total = total.saturating_add(n as u64);
        }
    }
    Ok(total)
}

fn precheck_zstd_frame_size(file: &mut File, max_bytes: u64, label: &str) -> CtfResult<()> {
    let mut header = [0u8; 18];
    let n = file
        .read(&mut header)
        .map_err(|err| CtfError::io(format!("reading zstd header {label}"), err))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|err| CtfError::io(format!("rewinding zstd file {label}"), err))?;
    if let Some(prefix) = header.get(..n)
        && let Ok(Some(declared)) = zstd::zstd_safe::get_frame_content_size(prefix)
        && declared > max_bytes
    {
        return Err(CtfError::archive(format!(
            "zstd bomb guard: frame header declares {declared} bytes (> {max_bytes}) for {label}"
        )));
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> CtfResult<(File, u64)> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| CtfError::io(format!("stat {}", path.display()), err))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("refusing non-regular or symlink file: {}", path.display()),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|err| CtfError::io(format!("opening {}", path.display()), err))?;
    let fmeta = file
        .metadata()
        .map_err(|err| CtfError::io(format!("fstat {}", path.display()), err))?;
    if !fmeta.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("opened path is not a regular file: {}", path.display()),
        ));
    }
    Ok((file, fmeta.len()))
}

fn file_blake3_hex(path: &Path) -> CtfResult<String> {
    let (file, _) = open_regular_nofollow(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| CtfError::io(format!("hashing {}", path.display()), err))?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

struct Blake3Sink {
    hasher: blake3::Hasher,
}

impl Blake3Sink {
    fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
        }
    }

    fn finalize_hex(self) -> String {
        self.hasher.finalize().to_hex().to_string()
    }
}

impl Write for Blake3Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn verify_zstd_reader_blake3<R: Read>(
    reader: R,
    expected_size: u64,
    expected_blake3: &str,
    window_log_max: u32,
    label: &str,
) -> CtfResult<()> {
    let mut decoder =
        zstd::stream::read::Decoder::with_buffer(BufReader::with_capacity(STREAM_BUF_BYTES, reader))
            .map_err(|err| CtfError::archive(format!("zstd verify decoder init failed for {label}: {err}")))?;
    decoder
        .window_log_max(window_log_max)
        .map_err(|err| CtfError::archive(format!("zstd verify window_log_max failed for {label}: {err}")))?;
    let mut limit_writer = LimitWriter::new(Blake3Sink::new(), expected_size);
    if let Err(err) = stream_copy_buf(&mut decoder, &mut limit_writer) {
        if limit_writer.is_exceeded() {
            return Err(CtfError::archive(format!(
                "zstd verification exceeded expected size ({expected_size} bytes) for {label}"
            )));
        }
        return Err(CtfError::archive(format!(
            "zstd verification decode failed for {label}: {err}"
        )));
    }
    let decoded_bytes = limit_writer.bytes_written();
    let decoded_b3 = limit_writer.into_inner().finalize_hex();
    if decoded_bytes != expected_size {
        return Err(CtfError::archive(format!(
            "zstd verification size mismatch for {label}: expected {expected_size}, got {decoded_bytes}"
        )));
    }
    if !decoded_b3.eq_ignore_ascii_case(expected_blake3) {
        return Err(CtfError::archive(format!(
            "zstd verification blake3 mismatch for {label}: expected {expected_blake3}, got {decoded_b3}"
        )));
    }
    Ok(())
}

fn compressed_stream_blake3(comp_path: &Path, config: &PackConfig) -> CtfResult<(u64, String)> {
    let (mut src_file, comp_disk_size) = open_regular_nofollow(comp_path)?;
    let ratio_cap = if config.max_unpack_ratio > 0 {
        comp_disk_size
            .saturating_mul(config.max_unpack_ratio)
            .max(RATIO_GUARD_MIN_BYTES)
    } else {
        u64::MAX
    };
    let max_bytes = config.max_unpack_bytes.min(ratio_cap);
    let ext = extension_lower(comp_path);
    if ext == "zst" {
        let label = comp_path.display().to_string();
        precheck_zstd_frame_size(&mut src_file, max_bytes, &label)?;
    }
    let mut limit_writer = LimitWriter::new(Blake3Sink::new(), max_bytes);
    let copy_res = match ext.as_str() {
        "zst" => {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(BufReader::with_capacity(
                STREAM_BUF_BYTES,
                src_file,
            ))
            .map_err(|err| CtfError::archive(format!("zstd decoder init failed: {err}")))?;
            decoder
                .window_log_max(config.window_log_max)
                .map_err(|err| CtfError::archive(format!("zstd window_log_max failed: {err}")))?;
            stream_copy_buf(&mut decoder, &mut limit_writer)
        }
        "xz" => {
            let mut decoder = XzReader::new_mem_limit(
                BufReader::with_capacity(STREAM_BUF_BYTES, src_file),
                true,
                LEGACY_XZ_MEM_LIMIT_KB,
            );
            stream_copy_buf(&mut decoder, &mut limit_writer)
        }
        _ => {
            return Err(CtfError::validation(
                "codec",
                format!("unsupported compressed file extension for {}", comp_path.display()),
            ));
        }
    };
    if let Err(err) = copy_res {
        if limit_writer.is_exceeded() {
            return Err(CtfError::archive(format!(
                "decompression bomb guard triggered for {}: exceeded {max_bytes} bytes",
                comp_path.display()
            )));
        }
        return Err(CtfError::archive(format!(
            "verifying compressed stream {} failed: {err}",
            comp_path.display()
        )));
    }
    let decoded = limit_writer.bytes_written();
    let hex = limit_writer.into_inner().finalize_hex();
    Ok((decoded, hex))
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn compress_file_zstd(
    workspace: &Path,
    orig_rel: &str,
    config: &PackConfig,
) -> CtfResult<PackFileResult> {
    let src_path = validate_contained_rel_path(workspace, Path::new(orig_rel))?;
    let (src_file, stat_size) = open_regular_nofollow(&src_path)?;

    if stat_size == 0 {
        return Ok(PackFileResult {
            orig_rel: orig_rel.to_string(),
            comp_rel: None,
            action: PackAction::SkippedEmpty,
            codec: None,
            orig_size: 0,
            comp_size: 0,
            blake3_hex: Some(blake3::hash(&[]).to_hex().to_string()),
            reason: String::from("0-byte file skipped"),
        });
    }

    let ext = extension_lower(&src_path);
    if ALREADY_COMPRESSED_EXTENSIONS.contains(&ext.as_str()) {
        if stat_size > config.threshold_bytes {
            let b3 = if stat_size <= 250 * 1024 * 1024 {
                file_blake3_hex(&src_path).ok()
            } else {
                None
            };
            return Ok(PackFileResult {
                orig_rel: orig_rel.to_string(),
                comp_rel: None,
                action: PackAction::SkippedTooLarge,
                codec: None,
                orig_size: stat_size,
                comp_size: stat_size,
                blake3_hex: b3,
                reason: format!(
                    "already compressed (.{ext}) and exceeds threshold ({} > {})",
                    stat_size, config.threshold_bytes
                ),
            });
        }
        return Ok(PackFileResult {
            orig_rel: orig_rel.to_string(),
            comp_rel: Some(orig_rel.to_string()),
            action: PackAction::AlreadyCompressed,
            codec: Some(ext),
            orig_size: stat_size,
            comp_size: stat_size,
            blake3_hex: None,
            reason: String::from("already compressed"),
        });
    }

    let giant_budget = config
        .threshold_bytes
        .saturating_mul(4)
        .max(250 * 1024 * 1024);
    if GIANT_DISK_EXTENSIONS.contains(&ext.as_str()) && stat_size > giant_budget {
        return Ok(PackFileResult {
            orig_rel: orig_rel.to_string(),
            comp_rel: None,
            action: PackAction::SkippedTooLarge,
            codec: None,
            orig_size: stat_size,
            comp_size: stat_size,
            blake3_hex: None,
            reason: format!(
                "giant disk image (.{ext}, {} bytes) exceeds compression budget",
                stat_size
            ),
        });
    }

    let comp_rel = format!("{orig_rel}.zst");
    let dest_path = validate_contained_rel_path(workspace, Path::new(&comp_rel))?;
    let mut atomic = AtomicFile::create(&dest_path, MODE_PUBLIC)?;

    let mut tee_reader = TeeBlake3Reader::new(BufReader::with_capacity(STREAM_BUF_BYTES, src_file));
    let (comp_size, exceeded) = {
        let dest_file = atomic.as_file_mut()?;
        let limit_writer = LimitWriter::new(
            BufWriter::with_capacity(STREAM_BUF_BYTES, dest_file),
            config.threshold_bytes,
        );
        let mut encoder =
            zstd::stream::write::Encoder::new(limit_writer, config.profile.zstd_level())
                .map_err(|err| CtfError::archive(format!("zstd encoder init failed: {err}")))?;
        encoder
            .set_pledged_src_size(Some(stat_size))
            .map_err(|err| CtfError::archive(format!("zstd pledged_src_size failed: {err}")))?;
        encoder
            .window_log(config.profile.window_log())
            .map_err(|err| CtfError::archive(format!("zstd window_log failed: {err}")))?;
        if stat_size >= ZSTD_MT_MIN_FILE_BYTES {
            let workers = config.profile.effective_threads(config.threads);
            if workers > 1 {
                encoder
                    .multithread(workers)
                    .map_err(|err| CtfError::archive(format!("zstd multithread failed: {err}")))?;
            }
        }
        encoder
            .include_checksum(true)
            .map_err(|err| CtfError::archive(format!("zstd checksum option failed: {err}")))?;

        let copy_res = stream_copy_buf(&mut tee_reader, &mut encoder);
        if let Err(err) = copy_res {
            if encoder.get_ref().is_exceeded() {
                (encoder.get_ref().bytes_written(), true)
            } else {
                return Err(CtfError::archive(format!(
                    "zstd compression failed for {orig_rel}: {err}"
                )));
            }
        } else {
            match encoder.try_finish() {
                Ok(mut lw) => {
                    lw.flush().map_err(|err| {
                        CtfError::io(format!("flushing compressed {comp_rel}"), err)
                    })?;
                    (lw.bytes_written(), lw.is_exceeded())
                }
                Err((enc, err)) => {
                    if enc.get_ref().is_exceeded() {
                        (enc.get_ref().bytes_written(), true)
                    } else {
                        return Err(CtfError::archive(format!(
                            "zstd finish failed for {orig_rel}: {err}"
                        )));
                    }
                }
            }
        }
    };

    let bytes_read = tee_reader.bytes_read();
    let blake3_hex = tee_reader.finalize_hex();

    if exceeded || comp_size > config.threshold_bytes {
        drop(atomic);
        let verified_b3 = if bytes_read == stat_size {
            Some(blake3_hex)
        } else {
            None
        };
        return Ok(PackFileResult {
            orig_rel: orig_rel.to_string(),
            comp_rel: None,
            action: PackAction::SkippedTooLarge,
            codec: None,
            orig_size: stat_size,
            comp_size,
            blake3_hex: verified_b3,
            reason: format!(
                "compressed output exceeded threshold of {} bytes",
                config.threshold_bytes
            ),
        });
    }

    if bytes_read != stat_size {
        drop(atomic);
        return Err(CtfError::archive(format!(
            "source file {orig_rel} size changed during compression: fstat={stat_size}, read={bytes_read}"
        )));
    }
    let orig_size = bytes_read;

    if orig_size <= config.threshold_bytes && comp_size >= orig_size {
        drop(atomic);
        return Ok(PackFileResult {
            orig_rel: orig_rel.to_string(),
            comp_rel: None,
            action: PackAction::SkippedIncompressible,
            codec: None,
            orig_size,
            comp_size,
            blake3_hex: Some(blake3_hex),
            reason: format!(
                "incompressible file under threshold ({comp_size} >= {orig_size} bytes)"
            ),
        });
    }

    {
        let tmp_path = atomic.temp_path().ok_or_else(|| {
            CtfError::internal(format!("missing staging path for {comp_rel}"))
        })?;
        let (verify_file, _) = open_regular_nofollow(tmp_path)?;
        let verify_wlog = config.window_log_max.max(config.profile.window_log());
        if let Err(err) =
            verify_zstd_reader_blake3(verify_file, orig_size, &blake3_hex, verify_wlog, &comp_rel)
        {
            drop(atomic);
            return Err(err);
        }
    }

    atomic.commit()?;

    Ok(PackFileResult {
        orig_rel: orig_rel.to_string(),
        comp_rel: Some(comp_rel),
        action: PackAction::Compressed,
        codec: Some(String::from("zstd")),
        orig_size,
        comp_size,
        blake3_hex: Some(blake3_hex),
        reason: format!("compressed {orig_size} -> {comp_size} bytes (zstd)"),
    })
}

pub fn pack_workspace(
    workspace: &Path,
    config: &PackConfig,
    db: Option<&WorkspaceDb>,
) -> CtfResult<PackOutcome> {
    if !workspace.is_dir() {
        return Err(CtfError::not_found(
            "workspace",
            workspace.display().to_string(),
        ));
    }

    let ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let lock_mgr = ProcessLockManager::for_workspace(&ws);
    let _lock = lock_mgr.acquire_with_timeout(&LockKind::GitOrPackOp, "pack", PACK_LOCK_TIMEOUT)?;
    pack_workspace_unlocked(&ws, config, db)
}

pub(crate) fn pack_workspace_unlocked(
    workspace: &Path,
    config: &PackConfig,
    db: Option<&WorkspaceDb>,
) -> CtfResult<PackOutcome> {
    if !workspace.is_dir() {
        return Err(CtfError::not_found(
            "workspace",
            workspace.display().to_string(),
        ));
    }

    let ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut manifest = load_manifest(&ws)?;
    manifest.version = PACK_MANIFEST_VERSION;
    manifest.threshold_bytes = config.threshold_bytes;

    let mut candidates: Vec<String> = Vec::new();
    let walker = WalkBuilder::new(&ws)
        .standard_filters(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .hidden(false)
        .follow_links(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !is_extracted_metadata_or_staging(name.as_ref())
                && !matches!(
                    name.as_ref(),
                    ".git"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".pytest_cache"
                        | ".ctf"
                        | ".ctf-bot"
                        | ".agents"
                        | "node_modules"
                )
        })
        .build();

    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy();
        if fname.ends_with(".skipped.json") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&ws) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let fsize = meta.len();
        let ext = extension_lower(path);
        let in_challenge_dir = rel
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(s) if s == "challenge"));

        if fsize == 0 && !config.pack_all && !in_challenge_dir {
            continue;
        }
        if fsize > 0 && fsize < config.min_size_bytes && !config.pack_all {
            continue;
        }
        if !config.pack_all
            && EXCLUDED_TEXT_EXTENSIONS.contains(&ext.as_str())
            && fsize < 1024 * 1024
        {
            continue;
        }
        if config.pack_all
            || in_challenge_dir
            || fsize >= config.threshold_bytes
            || ALREADY_COMPRESSED_EXTENSIONS.contains(&ext.as_str())
        {
            candidates.push(path_to_posix(rel));
        }
    }
    candidates.sort();

    let mut results = Vec::with_capacity(candidates.len());
    let mut compressed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut kept_count = 0usize;
    let mut original_total_bytes = 0u64;
    let mut compressed_total_bytes = 0u64;
    let mut all_skipped_too_large: Vec<String> = Vec::new();

    for chunk in candidates.chunks(PACK_BATCH_SIZE) {
        let mut worker_cfg = config.clone();
        if chunk.len() > 1 {
            worker_cfg.threads = Some(1);
        }
        let chunk_results: Vec<CtfResult<PackFileResult>> = chunk
            .par_iter()
            .map(|orig_rel| compress_file_zstd(&ws, orig_rel, &worker_cfg))
            .collect();

        let mut chunk_manifest_dirty = false;
        let mut chunk_db_entries: Vec<PackEntry> = Vec::new();
        let mut chunk_originals_to_remove: Vec<String> = Vec::new();

        for (orig_rel, res_result) in chunk.iter().zip(chunk_results) {
            let res = res_result?;
            match res.action {
                PackAction::Compressed => {
                    if let (Some(comp_rel), Some(blake3_hex)) =
                        (res.comp_rel.clone(), res.blake3_hex.clone())
                    {
                        let entry = PackManifestEntry {
                            orig_rel: orig_rel.clone(),
                            comp_rel: comp_rel.clone(),
                            codec: res.codec.clone().unwrap_or_else(|| String::from("zstd")),
                            orig_size: res.orig_size,
                            comp_size: res.comp_size,
                            blake3_hex,
                            sha256_hex: None,
                            created_at: Utc::now().timestamp(),
                        };
                        manifest.packed.insert(orig_rel.clone(), entry.clone());
                        manifest.skipped.remove(orig_rel);
                        chunk_manifest_dirty = true;
                        chunk_db_entries.push(PackEntry {
                            orig_rel: entry.orig_rel,
                            comp_rel: entry.comp_rel.clone(),
                            codec: entry.codec,
                            orig_size: entry.orig_size,
                            comp_size: entry.comp_size,
                            blake3_hex: entry.blake3_hex,
                            created_at: entry.created_at,
                        });
                        if config.replace_original && orig_rel != &comp_rel {
                            chunk_originals_to_remove.push(orig_rel.clone());
                        }
                    }
                    compressed_count = compressed_count.saturating_add(1);
                    original_total_bytes = original_total_bytes.saturating_add(res.orig_size);
                    compressed_total_bytes = compressed_total_bytes.saturating_add(res.comp_size);
                }
                PackAction::SkippedTooLarge => {
                    manifest.skipped.insert(
                        orig_rel.clone(),
                        SkippedManifestEntry {
                            orig_rel: orig_rel.clone(),
                            orig_size: res.orig_size,
                            comp_size: Some(res.comp_size),
                            blake3_hex: res.blake3_hex.clone(),
                            reason: res.reason.clone(),
                        },
                    );
                    write_skipped_stub(&ws, orig_rel, &res, config.threshold_bytes)?;
                    all_skipped_too_large.push(orig_rel.clone());
                    chunk_manifest_dirty = true;
                    skipped_count = skipped_count.saturating_add(1);
                }
                PackAction::SkippedEmpty
                | PackAction::SkippedIncompressible
                | PackAction::IgnoredSmall => {
                    skipped_count = skipped_count.saturating_add(1);
                }
                PackAction::AlreadyCompressed => {
                    kept_count = kept_count.saturating_add(1);
                }
            }
            results.push(res);
        }

        if chunk_manifest_dirty {
            save_manifest_with_policy(&ws, &manifest, SyncPolicy::AtomicNoSync)?;
        }
        if let Some(workspace_db) = db
            && !chunk_db_entries.is_empty()
        {
            workspace_db.transaction(|tx_db| {
                for entry in &chunk_db_entries {
                    tx_db.upsert_pack_entry(entry)?;
                }
                Ok(())
            })?;
        }
        for orig_rel in chunk_originals_to_remove {
            let orig_path = validate_contained_rel_path(&ws, Path::new(&orig_rel))?;
            fs::remove_file(&orig_path).map_err(|err| {
                CtfError::io(
                    format!("removing original file {} after pack", orig_path.display()),
                    err,
                )
            })?;
        }
    }

    if !all_skipped_too_large.is_empty() {
        ensure_gitignored(&ws, &all_skipped_too_large)?;
    }

    save_manifest(&ws, &manifest)?;

    let saved_bytes = original_total_bytes.saturating_sub(compressed_total_bytes);
    Ok(PackOutcome {
        workspace: ws,
        total_scanned: candidates.len(),
        compressed_count,
        skipped_count,
        kept_count,
        original_total_bytes,
        compressed_total_bytes,
        saved_bytes,
        results,
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnpackExpectations<'a> {
    pub orig_size: Option<u64>,
    pub blake3_hex: Option<&'a str>,
    pub sha256_hex: Option<&'a str>,
}

pub fn decompress_file_contained(
    workspace: &Path,
    comp_rel: &str,
    orig_rel: &str,
    expected: UnpackExpectations<'_>,
    config: &PackConfig,
    remove_compressed: bool,
) -> CtfResult<u64> {
    let comp_path = validate_contained_rel_path(workspace, Path::new(comp_rel))?;
    let dest_path = validate_contained_rel_path(workspace, Path::new(orig_rel))?;

    let (mut src_file, comp_disk_size) = open_regular_nofollow(&comp_path)?;
    let ratio_cap = if expected.orig_size.is_none() && config.max_unpack_ratio > 0 {
        comp_disk_size
            .saturating_mul(config.max_unpack_ratio)
            .max(RATIO_GUARD_MIN_BYTES)
    } else {
        u64::MAX
    };
    let mut max_bytes = config.max_unpack_bytes.min(ratio_cap);
    if let Some(exp) = expected.orig_size {
        max_bytes = max_bytes.min(exp);
    }

    let ext = extension_lower(&comp_path);
    if ext == "zst" {
        precheck_zstd_frame_size(&mut src_file, max_bytes, comp_rel)?;
    }

    let track_sha = expected.sha256_hex.is_some();
    let mut atomic = AtomicFile::create(&dest_path, MODE_PUBLIC)?;

    let (written, blake3_hex, sha256_hex) = {
        let out_file = atomic.as_file_mut()?;
        let digest_writer =
            TeeDigestWriter::new(BufWriter::with_capacity(STREAM_BUF_BYTES, out_file), track_sha);
        let mut limit_writer = LimitWriter::new(digest_writer, max_bytes);

        let copy_res = match ext.as_str() {
            "zst" => {
                let mut decoder = zstd::stream::read::Decoder::with_buffer(
                    BufReader::with_capacity(STREAM_BUF_BYTES, src_file),
                )
                .map_err(|err| CtfError::archive(format!("zstd decoder init failed: {err}")))?;
                decoder
                    .window_log_max(config.window_log_max)
                    .map_err(|err| CtfError::archive(format!("zstd window_log_max failed: {err}")))?;
                stream_copy_buf(&mut decoder, &mut limit_writer)
            }
            "xz" => {
                let mut decoder = XzReader::new_mem_limit(
                    BufReader::with_capacity(STREAM_BUF_BYTES, src_file),
                    true,
                    LEGACY_XZ_MEM_LIMIT_KB,
                );
                stream_copy_buf(&mut decoder, &mut limit_writer)
            }
            _ => {
                return Err(CtfError::validation(
                    "codec",
                    format!("unsupported compressed file extension for {comp_rel}"),
                ));
            }
        };

        if let Err(err) = copy_res {
            if limit_writer.is_exceeded() {
                return Err(CtfError::archive(format!(
                    "decompression bomb guard triggered for {comp_rel}: exceeded {max_bytes} bytes"
                )));
            }
            return Err(CtfError::archive(format!(
                "decompression failed for {comp_rel}: {err}"
            )));
        }

        limit_writer
            .flush()
            .map_err(|err| CtfError::io(format!("flushing unpacked {orig_rel}"), err))?;
        let written = limit_writer.bytes_written();
        let (_, b3, sha) = limit_writer.into_inner().finish_digests();
        (written, b3, sha)
    };

    if let Some(exp_size) = expected.orig_size
        && written != exp_size
    {
        drop(atomic);
        return Err(CtfError::archive(format!(
            "unpacked size mismatch for {orig_rel}: expected {exp_size}, got {written}"
        )));
    }

    if let Some(exp_b3) = expected.blake3_hex
        && !exp_b3.is_empty()
        && !blake3_hex.eq_ignore_ascii_case(exp_b3)
    {
        drop(atomic);
        return Err(CtfError::archive(format!(
            "blake3 integrity mismatch for {orig_rel}: expected {exp_b3}, got {blake3_hex}"
        )));
    }

    if let Some(exp_sha) = expected.sha256_hex
        && !exp_sha.is_empty()
        && !sha256_hex
            .as_deref()
            .is_some_and(|got| got.eq_ignore_ascii_case(exp_sha))
    {
        drop(atomic);
        return Err(CtfError::archive(format!(
            "sha256 integrity mismatch for {orig_rel}"
        )));
    }

    atomic.commit()?;

    if remove_compressed && comp_path != dest_path {
        fs::remove_file(&comp_path).map_err(|err| {
            CtfError::io(
                format!("removing compressed archive {} after unpack", comp_path.display()),
                err,
            )
        })?;
    }

    Ok(written)
}

pub fn unpack_workspace(
    workspace: &Path,
    config: &PackConfig,
    remove_compressed: bool,
    db: Option<&WorkspaceDb>,
) -> CtfResult<UnpackOutcome> {
    if !workspace.is_dir() {
        return Err(CtfError::not_found(
            "workspace",
            workspace.display().to_string(),
        ));
    }

    let ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let lock_mgr = ProcessLockManager::for_workspace(&ws);
    let _lock =
        lock_mgr.acquire_with_timeout(&LockKind::GitOrPackOp, "unpack", PACK_LOCK_TIMEOUT)?;

    let mut manifest = load_manifest(&ws)?;
    if manifest.packed.is_empty()
        && let Some(workspace_db) = db
        && let Ok(db_entries) = workspace_db.list_pack_entries()
    {
        for e in db_entries {
            manifest.packed.insert(
                e.orig_rel.clone(),
                PackManifestEntry {
                    orig_rel: e.orig_rel,
                    comp_rel: e.comp_rel,
                    codec: e.codec,
                    orig_size: e.orig_size,
                    comp_size: e.comp_size,
                    blake3_hex: e.blake3_hex,
                    sha256_hex: None,
                    created_at: e.created_at,
                },
            );
        }
    }
    let mut unpacked_files = Vec::new();
    let mut skipped_existing = Vec::new();
    let mut errors = Vec::new();
    let mut remaining_ws_budget = config.max_workspace_unpack_bytes;

    if !manifest.packed.is_empty() {
        let entries: Vec<PackManifestEntry> = manifest.packed.values().cloned().collect();
        let mut unpacked_keys = Vec::new();

        for entry in entries {
            let is_legacy_v1 = entry.created_at == 0 && entry.sha256_hex.is_some();
            if !is_legacy_v1 && (entry.orig_size == 0 || entry.blake3_hex.len() != 64) {
                errors.push(format!(
                    "{}: invalid v2 manifest entry (missing orig_size or blake3_hex)",
                    entry.orig_rel
                ));
                continue;
            }

            let comp_path = match validate_contained_rel_path(&ws, Path::new(&entry.comp_rel)) {
                Ok(p) => p,
                Err(err) => {
                    errors.push(format!("{}: {err}", entry.comp_rel));
                    continue;
                }
            };
            let orig_path = match validate_contained_rel_path(&ws, Path::new(&entry.orig_rel)) {
                Ok(p) => p,
                Err(err) => {
                    errors.push(format!("{}: {err}", entry.orig_rel));
                    continue;
                }
            };

            if !comp_path.is_file() {
                continue;
            }

            if orig_path.is_file()
                && !entry.blake3_hex.is_empty()
                && let Ok(existing_b3) = file_blake3_hex(&orig_path)
                && existing_b3.eq_ignore_ascii_case(&entry.blake3_hex)
            {
                skipped_existing.push(entry.orig_rel.clone());
                if remove_compressed && comp_path != orig_path {
                    match fs::remove_file(&comp_path) {
                        Ok(()) => unpacked_keys.push(entry.orig_rel.clone()),
                        Err(err) => {
                            errors.push(format!(
                                "{}: failed removing redundant archive: {err}",
                                entry.comp_rel
                            ));
                        }
                    }
                }
                continue;
            }

            if remaining_ws_budget == 0 {
                errors.push(format!(
                    "{}: workspace cumulative unpack budget ({} bytes) exhausted",
                    entry.comp_rel, config.max_workspace_unpack_bytes
                ));
                continue;
            }

            let exp_size = if entry.orig_size > 0 {
                Some(entry.orig_size)
            } else {
                None
            };
            let exp_b3 = if entry.blake3_hex.is_empty() {
                None
            } else {
                Some(entry.blake3_hex.as_str())
            };
            let exp_sha = entry.sha256_hex.as_deref();

            let mut file_cfg = config.clone();
            file_cfg.max_unpack_bytes = config.max_unpack_bytes.min(remaining_ws_budget);

            match decompress_file_contained(
                &ws,
                &entry.comp_rel,
                &entry.orig_rel,
                UnpackExpectations {
                    orig_size: exp_size,
                    blake3_hex: exp_b3,
                    sha256_hex: exp_sha,
                },
                &file_cfg,
                remove_compressed,
            ) {
                Ok(written) => {
                    remaining_ws_budget = remaining_ws_budget.saturating_sub(written);
                    unpacked_files.push(entry.orig_rel.clone());
                    if remove_compressed {
                        unpacked_keys.push(entry.orig_rel.clone());
                    }
                }
                Err(err) => errors.push(format!("{}: {err}", entry.comp_rel)),
            }
        }

        if remove_compressed && !unpacked_keys.is_empty() {
            for k in &unpacked_keys {
                manifest.packed.remove(k);
            }
            if let Some(workspace_db) = db {
                let _ = workspace_db.transaction(|tx_db| {
                    for k in &unpacked_keys {
                        let _ = tx_db.delete_pack_entry(k);
                    }
                    Ok(())
                });
            }
            let _ = save_manifest(&ws, &manifest);
        }
    } else {
        let walker = WalkBuilder::new(&ws)
            .standard_filters(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .hidden(false)
            .follow_links(false)
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                !is_extracted_metadata_or_staging(name.as_ref())
                    && !matches!(name.as_ref(), ".git" | ".ctf-bot" | ".agents")
            })
            .build();

        let mut archives: Vec<(String, String)> = Vec::new();
        for entry in walker.flatten() {
            let Some(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() || ft.is_symlink() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&ws) else {
                continue;
            };
            let comp_rel = path_to_posix(rel);
            if let Some(orig_rel) = comp_rel.strip_suffix(".zst") {
                archives.push((comp_rel.clone(), orig_rel.to_string()));
            } else if let Some(orig_rel) = comp_rel.strip_suffix(".xz") {
                archives.push((comp_rel.clone(), orig_rel.to_string()));
            }
        }
        archives.sort();

        for (comp_rel, orig_rel) in archives {
            let orig_path = match validate_contained_rel_path(&ws, Path::new(&orig_rel)) {
                Ok(p) => p,
                Err(err) => {
                    errors.push(format!("{comp_rel}: {err}"));
                    continue;
                }
            };
            if orig_path.is_file() {
                let comp_path = match validate_contained_rel_path(&ws, Path::new(&comp_rel)) {
                    Ok(p) => p,
                    Err(err) => {
                        errors.push(format!("{comp_rel}: {err}"));
                        continue;
                    }
                };
                match (
                    file_blake3_hex(&orig_path),
                    compressed_stream_blake3(&comp_path, config),
                ) {
                    (Ok(existing_b3), Ok((_, stream_b3)))
                        if existing_b3.eq_ignore_ascii_case(&stream_b3) =>
                    {
                        skipped_existing.push(orig_rel);
                        if remove_compressed
                            && comp_path != orig_path
                            && let Err(err) = fs::remove_file(&comp_path)
                        {
                            errors.push(format!("{comp_rel}: failed removing verified archive: {err}"));
                        }
                    }
                    (Ok(_), Ok(_)) => {
                        errors.push(format!(
                            "{comp_rel}: existing file {orig_rel} does not match decompressed stream digest; refusing to remove archive"
                        ));
                    }
                    (Err(err), _) => {
                        errors.push(format!(
                            "{comp_rel}: failed hashing existing {orig_rel} for verification: {err}"
                        ));
                    }
                    (_, Err(err)) => {
                        errors.push(format!(
                            "{comp_rel}: failed verifying archive against existing {orig_rel}: {err}"
                        ));
                    }
                }
                continue;
            }
            if remaining_ws_budget == 0 {
                errors.push(format!(
                    "{comp_rel}: workspace cumulative unpack budget ({} bytes) exhausted",
                    config.max_workspace_unpack_bytes
                ));
                continue;
            }
            let mut file_cfg = config.clone();
            file_cfg.max_unpack_bytes = config.max_unpack_bytes.min(remaining_ws_budget);
            match decompress_file_contained(
                &ws,
                &comp_rel,
                &orig_rel,
                UnpackExpectations::default(),
                &file_cfg,
                remove_compressed,
            ) {
                Ok(written) => {
                    remaining_ws_budget = remaining_ws_budget.saturating_sub(written);
                    unpacked_files.push(orig_rel);
                }
                Err(err) => errors.push(format!("{comp_rel}: {err}")),
            }
        }
    }

    Ok(UnpackOutcome {
        workspace: ws,
        unpacked_files,
        skipped_existing,
        errors,
    })
}

fn write_skipped_stub(
    workspace: &Path,
    orig_rel: &str,
    res: &PackFileResult,
    threshold_bytes: u64,
) -> CtfResult<()> {
    let stub_rel = format!("{orig_rel}.skipped.json");
    let stub_path = validate_contained_rel_path(workspace, Path::new(&stub_rel))?;
    let file_name = Path::new(orig_rel)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| orig_rel.to_string());
    let payload = serde_json::json!({
        "original_file": file_name,
        "original_path": orig_rel,
        "original_size": res.orig_size,
        "blake3": res.blake3_hex,
        "status": "skipped_too_large",
        "reason": res.reason,
        "threshold_bytes": threshold_bytes,
    });
    let mut rendered = serde_json::to_vec_pretty(&payload)?;
    rendered.push(b'\n');
    AtomicFile::write_atomic(&stub_path, &rendered, MODE_PUBLIC)
}

fn escape_gitignore_pattern(rel_posix: &str) -> String {
    let mut escaped = String::with_capacity(rel_posix.len());
    for ch in rel_posix.chars() {
        if matches!(ch, '\\' | '[' | ']' | '*' | '?' | '#' | '!') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    if escaped.ends_with(' ') {
        escaped.pop();
        escaped.push_str("\\ ");
    }
    escaped
}

fn ensure_gitignored(workspace: &Path, rel_paths: &[String]) -> CtfResult<()> {
    let gitignore_path = workspace.join(".gitignore");
    let existing = match open_regular_nofollow(&gitignore_path) {
        Ok((mut file, _)) => {
            let mut raw = String::new();
            file.read_to_string(&mut raw)
                .map_err(|err| CtfError::io(format!("reading {}", gitignore_path.display()), err))?;
            raw
        }
        Err(CtfError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            String::new()
        }
        Err(err) => return Err(err),
    };
    let mut existing_lines: HashSet<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let mut additions = Vec::new();
    for rp in rel_paths {
        let escaped = escape_gitignore_pattern(rp);
        let slashed = format!("/{escaped}");
        if !existing_lines.contains(&escaped) && !existing_lines.contains(&slashed) {
            existing_lines.insert(slashed.clone());
            additions.push(slashed);
        }
    }
    if additions.is_empty() {
        return Ok(());
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in additions {
        updated.push_str(&entry);
        updated.push('\n');
    }
    AtomicFile::write_atomic(&gitignore_path, updated.as_bytes(), MODE_PUBLIC)
}

fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lzma_rust2::{XzOptions, XzWriter};

    #[test]
    fn streaming_zstd_pack_and_unpack_roundtrip_and_zero_byte_skip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("pwn/baby/challenge");
        fs::create_dir_all(&chall_dir)?;

        let payload = b"A".repeat(128 * 1024);
        let bin_path = chall_dir.join("chall.elf");
        fs::write(&bin_path, &payload)?;

        let empty_path = chall_dir.join("empty.dat");
        fs::write(&empty_path, b"")?;

        let cfg = PackConfig {
            profile: CompressionProfile::Balanced,
            min_size_bytes: 1024,
            threshold_bytes: 10 * 1024 * 1024,
            replace_original: true,
            ..PackConfig::default()
        };

        let pack_out = pack_workspace(tmp.path(), &cfg, None)?;
        assert_eq!(pack_out.compressed_count, 1);
        assert!(!bin_path.exists());
        assert!(chall_dir.join("chall.elf.zst").is_file());
        assert!(empty_path.is_file());
        assert!(!chall_dir.join("empty.dat.zst").exists());

        let manifest = load_manifest(tmp.path())?;
        assert!(manifest.packed.contains_key("pwn/baby/challenge/chall.elf"));

        let unpack_out = unpack_workspace(tmp.path(), &cfg, true, None)?;
        assert_eq!(unpack_out.unpacked_files.len(), 1);
        assert!(unpack_out.errors.is_empty());
        assert_eq!(fs::read(&bin_path)?, payload);
        assert!(!chall_dir.join("chall.elf.zst").exists());
        Ok(())
    }

    #[test]
    fn incompressible_file_under_threshold_is_skipped() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("crypto/rand/challenge");
        fs::create_dir_all(&chall_dir)?;

        let mut noise = vec![0u8; 4096];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for byte in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = (x & 0xff) as u8;
        }
        let target = chall_dir.join("noise.dat");
        fs::write(&target, &noise)?;

        let cfg = PackConfig {
            min_size_bytes: 1024,
            threshold_bytes: 1024 * 1024,
            ..PackConfig::default()
        };
        let res = compress_file_zstd(tmp.path(), "crypto/rand/challenge/noise.dat", &cfg)?;
        assert_eq!(res.action, PackAction::SkippedIncompressible);
        assert!(!chall_dir.join("noise.dat.zst").exists());
        Ok(())
    }

    #[test]
    fn unpack_enforces_bomb_guard_and_path_traversal_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("misc/bomb/challenge");
        fs::create_dir_all(&chall_dir)?;

        let big_zeros = vec![0u8; 512 * 1024];
        let zst_path = chall_dir.join("bomb.bin.zst");
        {
            let f = File::create(&zst_path)?;
            let mut enc = zstd::stream::write::Encoder::new(f, 9)?;
            enc.write_all(&big_zeros)?;
            enc.finish()?;
        }

        let strict_cfg = PackConfig {
            max_unpack_bytes: 64 * 1024,
            ..PackConfig::default()
        };
        let err = decompress_file_contained(
            tmp.path(),
            "misc/bomb/challenge/bomb.bin.zst",
            "misc/bomb/challenge/bomb.bin",
            UnpackExpectations::default(),
            &strict_cfg,
            false,
        );
        assert!(err.is_err());
        assert!(!chall_dir.join("bomb.bin").exists());

        let trav = decompress_file_contained(
            tmp.path(),
            "misc/bomb/challenge/bomb.bin.zst",
            "../../escape.bin",
            UnpackExpectations::default(),
            &PackConfig::default(),
            false,
        );
        assert!(trav.is_err());
        Ok(())
    }

    #[test]
    fn legacy_xz_readonly_unpack_via_lzma_rust2() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("rev/old/challenge");
        fs::create_dir_all(&chall_dir)?;

        let original = b"legacy xz challenge payload ".repeat(2000);
        let xz_path = chall_dir.join("legacy.bin.xz");
        {
            let file = File::create(&xz_path)?;
            let mut writer = XzWriter::new(file, XzOptions::with_preset(3))?;
            writer.write_all(&original)?;
            writer.finish()?;
        }

        let cfg = PackConfig::default();
        let outcome = unpack_workspace(tmp.path(), &cfg, true, None)?;
        assert_eq!(outcome.unpacked_files, vec![String::from("rev/old/challenge/legacy.bin")]);
        assert!(outcome.errors.is_empty());
        assert_eq!(fs::read(chall_dir.join("legacy.bin"))?, original);
        assert!(!xz_path.exists());
        Ok(())
    }

    #[test]
    fn pack_syncs_sqlite_pack_entries_and_aborts_oversized_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("pwn/dbtest/challenge");
        fs::create_dir_all(&chall_dir)?;

        let compressible = b"CTF_TEST_BLOCK_".repeat(4000);
        fs::write(chall_dir.join("small.bin"), &compressible)?;

        let mut noisy = vec![0u8; 32 * 1024];
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for byte in &mut noisy {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = (x & 0xff) as u8;
        }
        fs::write(chall_dir.join("huge_noise.bin"), &noisy)?;

        let db = WorkspaceDb::open(tmp.path())?;
        let cfg = PackConfig {
            profile: CompressionProfile::Fast,
            min_size_bytes: 1024,
            threshold_bytes: 8 * 1024,
            replace_original: true,
            ..PackConfig::default()
        };

        let out = pack_workspace(tmp.path(), &cfg, Some(&db))?;
        assert_eq!(out.compressed_count, 1);
        assert!(chall_dir.join("small.bin.zst").is_file());
        assert!(chall_dir.join("huge_noise.bin.skipped.json").is_file());
        assert!(!chall_dir.join("huge_noise.bin.zst").exists());

        let db_entries = db.list_pack_entries()?;
        assert_eq!(db_entries.len(), 1);
        let first = db_entries.first().ok_or("missing pack entry in sqlite")?;
        assert_eq!(first.orig_rel, "pwn/dbtest/challenge/small.bin");
        assert_eq!(first.codec, "zstd");

        let unpacked = unpack_workspace(tmp.path(), &cfg, true, Some(&db))?;
        assert_eq!(unpacked.unpacked_files.len(), 1);
        assert!(db.list_pack_entries()?.is_empty());
        assert_eq!(fs::read(chall_dir.join("small.bin"))?, compressible);
        Ok(())
    }

    #[test]
    fn manifestless_unpack_refuses_to_delete_archive_on_digest_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("pwn/verify/challenge");
        fs::create_dir_all(&chall_dir)?;

        let real_payload = b"REAL_CHALLENGE_PAYLOAD_".repeat(400);
        let zst_path = chall_dir.join("data.bin.zst");
        {
            let f = File::create(&zst_path)?;
            let mut enc = zstd::stream::write::Encoder::new(f, 3)?;
            enc.write_all(&real_payload)?;
            enc.finish()?;
        }

        let orig_path = chall_dir.join("data.bin");
        fs::write(&orig_path, b"CORRUPT_OR_TRUNCATED_FILE")?;

        let cfg = PackConfig::default();
        let out_mismatch = unpack_workspace(tmp.path(), &cfg, true, None)?;
        assert!(zst_path.is_file());
        assert!(!out_mismatch.errors.is_empty());
        assert!(out_mismatch.skipped_existing.is_empty());

        fs::write(&orig_path, &real_payload)?;
        let out_match = unpack_workspace(tmp.path(), &cfg, true, None)?;
        assert!(out_match.errors.is_empty());
        assert_eq!(
            out_match.skipped_existing,
            vec![String::from("pwn/verify/challenge/data.bin")]
        );
        assert!(!zst_path.exists());
        Ok(())
    }

    #[test]
    fn digest_comparison_is_case_insensitive_and_gitignore_escapes_globs()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("misc/case/challenge");
        fs::create_dir_all(&chall_dir)?;

        let payload = b"CASE_INSENSITIVE_DIGEST_TEST_".repeat(500);
        let orig_rel = "misc/case/challenge/sample.bin";
        let comp_rel = "misc/case/challenge/sample.bin.zst";
        fs::write(tmp.path().join(orig_rel), &payload)?;

        let cfg = PackConfig {
            min_size_bytes: 64,
            threshold_bytes: 1024 * 1024,
            ..PackConfig::default()
        };
        let res = compress_file_zstd(tmp.path(), orig_rel, &cfg)?;
        assert_eq!(res.action, PackAction::Compressed);
        assert_eq!(res.orig_size, payload.len() as u64);

        let b3_upper = blake3::hash(&payload).to_hex().to_string().to_ascii_uppercase();
        let sha_upper = hex::encode(Sha256::digest(&payload)).to_ascii_uppercase();
        fs::remove_file(tmp.path().join(orig_rel))?;

        let unpacked = decompress_file_contained(
            tmp.path(),
            comp_rel,
            orig_rel,
            UnpackExpectations {
                orig_size: Some(payload.len() as u64),
                blake3_hex: Some(&b3_upper),
                sha256_hex: Some(&sha_upper),
            },
            &cfg,
            true,
        )?;
        assert_eq!(unpacked, payload.len() as u64);
        assert_eq!(fs::read(tmp.path().join(orig_rel))?, payload);

        ensure_gitignored(
            tmp.path(),
            &[String::from("dir/a[1]*?#!b.bin")],
        )?;
        let gi = fs::read_to_string(tmp.path().join(".gitignore"))?;
        assert!(gi.contains(r"/dir/a\[1\]\*\?\#\!b.bin"));

        fs::create_dir_all(tmp.path().join(".ctf-bot/challenge"))?;
        fs::create_dir_all(tmp.path().join(".agents/challenge"))?;
        fs::write(tmp.path().join(".ctf-bot/challenge/tok.bin"), b"A".repeat(4096))?;
        fs::write(tmp.path().join(".agents/challenge/tok.bin"), b"A".repeat(4096))?;
        let pack_out = pack_workspace(
            tmp.path(),
            &PackConfig {
                min_size_bytes: 64,
                pack_all: true,
                replace_original: false,
                ..PackConfig::default()
            },
            None,
        )?;
        assert!(
            pack_out
                .results
                .iter()
                .all(|r| !r.orig_rel.starts_with(".ctf-bot/") && !r.orig_rel.starts_with(".agents/"))
        );
        Ok(())
    }

    #[test]
    fn unpack_rejects_tampered_v2_manifest_frame_header_bomb_and_cumulative_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let chall_dir = tmp.path().join("pwn/bomb/challenge");
        fs::create_dir_all(&chall_dir)?;

        let payload = vec![b'Z'; 128 * 1024];
        for name in ["a.bin", "b.bin", "c.bin"] {
            let f = File::create(chall_dir.join(format!("{name}.zst")))?;
            let mut enc = zstd::stream::write::Encoder::new(f, 6)?;
            enc.set_pledged_src_size(Some(payload.len() as u64))?;
            enc.write_all(&payload)?;
            enc.finish()?;
        }

        let cap_cfg = PackConfig {
            max_unpack_bytes: 200 * 1024,
            max_workspace_unpack_bytes: 200 * 1024,
            ..PackConfig::default()
        };
        let cap_out = unpack_workspace(tmp.path(), &cap_cfg, false, None)?;
        assert_eq!(cap_out.unpacked_files.len(), 1);
        assert_eq!(cap_out.errors.len(), 2);

        let frame_cfg = PackConfig {
            max_unpack_bytes: 32 * 1024,
            ..PackConfig::default()
        };
        let frame_err = decompress_file_contained(
            tmp.path(),
            "pwn/bomb/challenge/a.bin.zst",
            "pwn/bomb/challenge/a_out.bin",
            UnpackExpectations::default(),
            &frame_cfg,
            false,
        );
        assert!(frame_err.is_err());
        if let Err(err) = frame_err {
            assert!(err.to_string().contains("frame header declares"));
        }

        let mut tampered = PackManifest::default();
        tampered.packed.insert(
            String::from("pwn/bomb/challenge/a.bin"),
            PackManifestEntry {
                orig_rel: String::from("pwn/bomb/challenge/a.bin"),
                comp_rel: String::from("pwn/bomb/challenge/a.bin.zst"),
                codec: String::from("zstd"),
                orig_size: 0,
                comp_size: 100,
                blake3_hex: String::new(),
                sha256_hex: None,
                created_at: 1_700_000_000,
            },
        );
        save_manifest(tmp.path(), &tampered)?;
        let tamper_out = unpack_workspace(tmp.path(), &PackConfig::default(), false, None)?;
        assert!(tamper_out.unpacked_files.is_empty());
        assert!(
            tamper_out
                .errors
                .iter()
                .any(|e| e.contains("invalid v2 manifest entry"))
        );
        assert_eq!(CompressionProfile::Balanced.zstd_level(), 6);
        Ok(())
    }
}
