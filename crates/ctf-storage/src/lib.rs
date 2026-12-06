pub mod analysis_cache;
pub mod atomic;
pub mod db;
pub mod locks;
pub mod secrets;
pub mod writeup;

pub const STORAGE_VERSION: u32 = 1;

pub use analysis_cache::{
    AnalysisCachePruneReport, AnalysisCacheStore, DEFAULT_CACHE_TTL_SECS,
    DEFAULT_MAX_CACHE_ENTRIES, DEFAULT_MAX_CACHE_TOTAL_BYTES, hash_file_blake3,
};
pub use atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_DIR_PUBLIC, MODE_EXEC, MODE_PRIVATE, MODE_PUBLIC,
    SyncPolicy, ensure_dir_mode, resolve_contained_target, resolve_contained_target_canonical_root,
    write_atomic, write_atomic_contained, write_atomic_contained_with_policy,
    write_atomic_with_policy, write_contained_if_absent, write_contained_if_absent_canonical_root,
};
pub use db::{
    DB_SCHEMA_VERSION, DEFAULT_BUSY_TIMEOUT_MS, FtsMatch, FtsSearchHit, HoardedFlagRecord,
    HoardedFlagWithMeta, KeepaliveRecord, NewSolverFinding, NewSolverHypothesis, PackEntry,
    SearchableChallengeMeta, SharedArtifactFinding, SolverArtifactRecord, SolverFindingRecord,
    SolverHypothesisRecord, SolverPlaybookRecord, SolverRunRecord, SolverSessionRecord,
    SubmitHistoryRecord, VerificationReceiptRecord, WalCheckpointMode, WalCheckpointReport,
    WatchStateRecord, WorkspaceDb, WriteupCacheEntry, digest_flag, preview_flag,
};
pub use locks::{
    LockHandle, LockKind, LockLeaseMeta, ProcessLock, ProcessLockGuard, ProcessLockManager,
};
pub use secrets::{AuthBundle, SecretScope, SecretStore, VAULT_AAD};
pub use writeup::{
    COMPLETE_SCORE_THRESHOLD, FLAG_PLACEHOLDER, SIMILARITY_SKELETON, WriteupAssessment,
    WriteupAssessor, WriteupSignals, WriteupState,
};
