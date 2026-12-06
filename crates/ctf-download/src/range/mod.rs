mod engine;
mod hasher;
mod headers;
mod scheduler;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use engine::RangeDownloadEngine;
pub use hasher::{
    BoundedStreamingHasher, DEFAULT_HASH_QUEUE_BUDGET_BYTES, compute_file_blake3,
};
pub use headers::{
    ContentRange, RangeValidator, SignedUrlInspector, SignedUrlProvider, SignedUrlStatus,
    canonical_url_key, extract_filename_from_headers,
};
pub use scheduler::{
    DEFAULT_GLOBAL_CONCURRENCY, DEFAULT_PER_HOST_CONCURRENCY, DEFAULT_SEGMENT_SIZE_BYTES,
    DownloadPermit, DownloadScheduler, MIN_SEGMENT_SIZE_BYTES,
};

pub const DEFAULT_MIN_PARALLEL_SIZE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    Fast,
    #[default]
    Normal,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadedArtifact {
    pub path: PathBuf,
    pub canonical_url_key: String,
    pub final_url: String,
    pub size: u64,
    pub blake3_hex: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub verified_from_cache: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedArtifactMeta {
    pub size: u64,
    pub blake3_hex: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    #[serde(default)]
    pub cached_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RangeDownloadConfig {
    pub verify_mode: VerifyMode,
    pub min_parallel_size_bytes: u64,
    pub segment_size_bytes: u64,
    pub max_parallel_segments: usize,
    pub max_retries_per_segment: u32,
    pub max_file_size_bytes: u64,
    pub hasher_queue_budget_bytes: usize,
}

impl Default for RangeDownloadConfig {
    fn default() -> Self {
        Self {
            verify_mode: VerifyMode::Normal,
            min_parallel_size_bytes: DEFAULT_MIN_PARALLEL_SIZE_BYTES,
            segment_size_bytes: DEFAULT_SEGMENT_SIZE_BYTES,
            max_parallel_segments: 4,
            max_retries_per_segment: 3,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            hasher_queue_budget_bytes: DEFAULT_HASH_QUEUE_BUDGET_BYTES,
        }
    }
}
