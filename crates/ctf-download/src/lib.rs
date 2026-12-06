pub mod extract;
pub mod extract_archive;
pub mod providers;
pub mod range;
pub mod triage;
pub mod workspace;

pub const DOWNLOAD_VERSION: u32 = 1;

pub use extract::{
    ConnProto, ConnProvenance, ConnectionExtractor, ExtractedConnection, ExtractedLink,
    LinkExtractor, LinkSourceKind, html_to_markdown, trim_balanced_url,
};
pub use extract_archive::{
    ArchiveExtractOutcome, ArchiveExtractStatus, AutoExtractReport, DEFAULT_MAX_EXTRACT_FILES,
    DEFAULT_MAX_EXTRACT_NESTING_DEPTH, DEFAULT_MAX_EXTRACT_RATIO,
    DEFAULT_MAX_EXTRACT_SINGLE_FILE_BYTES, DEFAULT_MAX_EXTRACT_TOTAL_BYTES,
    EXTRACT_STAGING_PREFIX, EXTRACTED_MARKER_FILE, EXTRACTED_SUBDIR_NAME, ExtractConfig,
    ExtractedArchiveRecord, ExtractedManifest, auto_extract_dir, extracted_archive_names_set,
    extracted_dirs_set, is_extracted_metadata_or_staging, is_path_in_extracted_dirs,
    load_extracted_manifest,
};
pub use providers::{
    AuthScope, DownloaderRegistry, DropboxProvider, GDriveProvider, MAX_FOLDER_FILES,
    MAX_INTERSTITIAL_HTML_BYTES, MediafireProvider, MegaProvider, MegaTool, MegaToolKind,
    ProviderSpec, UrlClassification, host_matches_domain, is_known_file_extension,
};
pub use range::{
    BoundedStreamingHasher, CachedArtifactMeta, ContentRange, DEFAULT_GLOBAL_CONCURRENCY,
    DEFAULT_HASH_QUEUE_BUDGET_BYTES, DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MIN_PARALLEL_SIZE_BYTES,
    DEFAULT_PER_HOST_CONCURRENCY, DEFAULT_SEGMENT_SIZE_BYTES, DownloadPermit, DownloadScheduler,
    DownloadedArtifact, RangeDownloadConfig, RangeDownloadEngine, RangeValidator,
    SignedUrlInspector, SignedUrlProvider, SignedUrlStatus, VerifyMode, canonical_url_key,
    compute_file_blake3, extract_filename_from_headers,
};
pub use triage::{
    AutoTriageEngine, DEFAULT_MAX_ARCHIVE_BYTES, DEFAULT_MAX_ARCHIVE_ENTRIES,
    DEFAULT_MAX_BINARY_BYTES, DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_TEXT_BYTES,
    DEFAULT_MAX_WALK_DEPTH, DEFAULT_MAX_WALK_FILES, TriageConfig, detect_host_libc,
    infer_libc_from_image,
};
pub use workspace::{
    SummaryChallengeEntry, TEMPLATE_FUEL_LIMIT, WorkspaceBuildRequest, WorkspaceBuildResult,
    WorkspaceBuilder, md_cell_filter, md_inline_code_filter, md_url_filter, py_str_filter,
};
