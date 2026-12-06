pub mod git;
pub mod pack;
pub mod search;
pub mod storage;

pub use git::{
    BRANCH_PREFIX, DEFAULT_BASE_BRANCH, DEFAULT_GITIGNORE, DEFAULT_LARGE_FILE_THRESHOLD_BYTES,
    DEFAULT_REMOTE, FinishPhase, GIT_META_REL, GitCheckpointOptions, GitCheckpointOutcome,
    GitCliPolicy, GitCliRunner, GitFinishOptions, GitFinishOutcome, GitInitOptions,
    GitInitOutcome, GitPreparePullOptions, GitStatusSummary, GitSyncOptions, GitSyncOutcome,
    GitWorkspaceMeta, GitWorkspaceStatus, branch_name, parse_porcelain_v2_z,
    redact_git_url_credentials, scan_large_files, validate_remote_url,
};
pub use pack::{
    CompressionProfile, DEFAULT_MAX_UNPACK_BYTES, DEFAULT_PACK_MIN_SIZE_BYTES,
    DEFAULT_PACK_THRESHOLD_BYTES, DEFAULT_ZSTD_WINDOW_LOG_MAX, LEGACY_PACK_MANIFEST_REL,
    LimitWriter, PACK_MANIFEST_REL, PackAction, PackConfig, PackFileResult, PackManifest,
    PackManifestEntry, PackOutcome, SkippedManifestEntry, TeeBlake3Reader, UnpackExpectations,
    UnpackOutcome, compress_file_zstd, decompress_file_contained, load_manifest, pack_workspace,
    save_manifest, unpack_workspace,
};
pub use search::{SearchHit, SearchHitSource, SearchMode, SearchOutcome, SearchQuery, SearchService};
pub use storage::{
    ARCHIVE_DIR_NAME, ArchiveOutcome, ExportOptions, ExportOutcome, FlagRedactor, REDACTED_MARKER,
    UsageBreakdown, WorkspacePruneReport, WorkspaceUsage, archive_workspace, export_workspace,
    is_stripped_secret_path, prune_workspace_ephemera, redact_json_value,
    resolve_workspace_under_base, scan_usage, scan_workspace_usage, soft_delete_via_staging,
    soft_delete_workspace,
};
