pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod binary_cache;
pub mod category;
pub mod config;
pub mod error;
pub mod extension;
pub mod models;
pub mod sanitize;
pub mod secret;
pub mod theme;

pub use binary_cache::{
    BINARY_CACHE_SCHEMA_VERSION, BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome,
    BinaryGadgetEntry, BinarySymbolEntry, MAX_CACHE_GADGETS, MAX_CACHE_NOTES, MAX_CACHE_STRINGS,
    MAX_CACHE_SYMBOLS, MAX_SECCOMP_RULES, normalize_blake3_hex, validate_blake3_hex,
};
pub use category::{CategoryDef, CategoryRegistry, CategoryTier, KeywordMatchMode, KeywordRule};
pub use config::{
    AppConfig, BridgeConfig, BurpConfig, CliConfigOverrides, ConfigLoader, ConfigSource,
    ConfigWarning, DiagnosticsConfig, DownloadConfig, GitConfig, KeepaliveConfig, NetworkConfig,
    PlatformConfig, SolverConfig, StorageConfig, SubmitConfig, TriageConfig, UiConfig,
    WatchConfig, WorkspaceConfig, default_config_dir, default_config_dir_from_env,
    parse_dotenv_text,
};
pub use error::{CtfDiagnostic, CtfError, CtfResult, ErrorCode, ExitCode};
pub use extension::{ExtensionEntry, ExtensionKey, ExtensionLayer, ExtensionRegistry};
pub use models::{
    ArchiveEntryMeta, ArchiveTriage, AttachmentRef, BinaryFormat, BinaryTriage, BlockchainTriage,
    Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, ContainerTriage,
    CryptoTriage, ElfMitigations, EventWindow, FlagProgress, FlagState, ForensicTriage,
    MediaTriage, MlTriage, NoticeItem, PlatformCapabilities, PlatformInfo, RelroLevel,
    ScoreboardEntry, SolveAttribution, SolveState, SubmitResult, TriageReport, Verdict, WebTriage,
};
pub use sanitize::{
    DEFAULT_MAX_DIR_BYTES, DEFAULT_MAX_FILENAME_BYTES, contains_high_confidence_secret,
    extract_flag_format, is_placeholder_body, is_sensitive_key_name, redact_credentials_with_count,
    redact_flag_preview, redact_url_credentials, sanitize_dir_name, sanitize_filename,
    sanitize_terminal_text, sanitize_worker_key, scrub_json_value, scrub_log_line,
    scrub_sensitive_text, truncate_cells, validate_contained_rel_path,
};
pub use secret::SecretString;
pub use theme::{
    AMBER_PALETTE, CRIMSON_PALETTE, CYBERPUNK_PALETTE, ColorDepth, DRACULA_PALETTE,
    EXODIA_PALETTE, MATRIX_PALETTE, MONOKAI_PRO_PALETTE, NORD_PALETTE, PALETTE_ALIASES,
    PRESET_PALETTES, Palette, Rgb, SYNTHWAVE_PALETTE, TOKYO_NIGHT_PALETTE, lookup_palette,
    try_lookup_palette,
};
